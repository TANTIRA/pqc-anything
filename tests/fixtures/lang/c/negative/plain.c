#include <openssl/evp.h>
#include <openssl/sha.h>

/* Uses RSA and MD5? No: RSA_new() appears only in this comment. */
static int rsa_like(int x) { return x * 2; }

// EVP_md5(); RSA_generate_key_ex(rsa, 1024, e, NULL);
void digest(const unsigned char *d, size_t n, unsigned char *out) {
    SHA256(d, n, out);
    const EVP_MD *md = EVP_sha256();
    const EVP_CIPHER *c = EVP_aes_256_gcm();
    rsa_like(3);
}
