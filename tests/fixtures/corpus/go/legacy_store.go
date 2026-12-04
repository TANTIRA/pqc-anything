// Package store reads and writes records made by the old billing system, which hashed
// and encrypted them with the algorithms of its day.
package store

import (
	"crypto/cipher"
	"crypto/des"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rc4"
	"crypto/sha1"
	"encoding/hex"
	"os"
)

// Fingerprint is the record id of the old system: the MD5 of the record.
func Fingerprint(rec []byte) string {
	sum := md5.Sum(rec) // expect: go-md5
	return hex.EncodeToString(sum[:])
}

// ETag hashes a body in chunks.
func ETag(chunks [][]byte) string {
	h := sha1.New() // expect: go-sha1
	for _, c := range chunks {
		h.Write(c)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Mac is the webhook MAC the old partners still send.
func Mac(key, body []byte) []byte {
	m := hmac.New(
		sha1.New, // expect: go-sha1
		key,
	)
	m.Write(body)
	return m.Sum(nil)
}

// OpenRecord decrypts a record sealed with the old 3DES key in RECORD_KEY_PATH.
func OpenRecord(iv, sealed []byte) ([]byte, error) {
	key, err := os.ReadFile(os.Getenv("RECORD_KEY_PATH"))
	if err != nil {
		return nil, err
	}
	block, err := des.NewTripleDESCipher(key) // expect: go-3des
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(sealed))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(out, sealed)
	return out, nil
}

// OpenArchive decrypts the oldest archives, sealed with single DES.
func OpenArchive(key, iv, sealed []byte) ([]byte, error) {
	block, err := des.NewCipher(key) // expect: go-des
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(sealed))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(out, sealed)
	return out, nil
}

// Scramble is the cursor obfuscation of the old list API.
func Scramble(key, cursor []byte) ([]byte, error) {
	c, err := rc4.NewCipher(key) // expect: go-rc4
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(cursor))
	c.XORKeyStream(out, cursor)
	return out, nil
}
