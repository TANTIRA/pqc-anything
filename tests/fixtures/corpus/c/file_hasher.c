/*
 * Fingerprints uploaded files for the dedup index. The MD5 and SHA-1 columns
 * are still read by the old reporting jobs.
 */
#include <stdio.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/md5.h>
#include <openssl/sha.h>

#define CHUNK 65536

static int digest_file(FILE *f, const EVP_MD *md, unsigned char *out, unsigned int *len)
{
    unsigned char buf[CHUNK];
    size_t n;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (ctx == NULL || !EVP_DigestInit_ex(ctx, md, NULL))
        return 0;
    while ((n = fread(buf, 1, sizeof buf, f)) > 0)
        EVP_DigestUpdate(ctx, buf, n);
    EVP_DigestFinal_ex(ctx, out, len);
    EVP_MD_CTX_free(ctx);
    return 1;
}

int fingerprint(FILE *f, unsigned char *md5_out, unsigned char *sha1_out, unsigned char *sha256_out)
{
    unsigned int len;
    if (!digest_file(f, EVP_md5(), md5_out, &len)) // expect: c-md5
        return 0;
    rewind(f);
    if (!digest_file(f, EVP_sha1(), sha1_out, &len)) // expect: c-sha1
        return 0;
    rewind(f);
    return digest_file(f, EVP_sha256(), sha256_out, &len);
}

void quick_md5(const unsigned char *data, size_t n, unsigned char out[MD5_DIGEST_LENGTH])
{
    MD5(data, n, out); // expect: c-md5
}

void quick_sha1(const unsigned char *data, size_t n, unsigned char out[SHA_DIGEST_LENGTH])
{
    SHA1(data, n, out); // expect: c-sha1
}

void streaming_sha1(const unsigned char *a, size_t na, const unsigned char *b, size_t nb,
                    unsigned char out[SHA_DIGEST_LENGTH])
{
    SHA_CTX c;
    SHA1_Init(&c); // expect: c-sha1
    SHA1_Update(&c, // expect: c-sha1
                a, na);
    SHA1_Update(&c, b, nb); // expect: c-sha1
    SHA1_Final(out, &c); // expect: c-sha1
}

void streaming_md5(const unsigned char *data, size_t n, unsigned char out[MD5_DIGEST_LENGTH])
{
    MD5_CTX c;
    MD5_Init(&c); // expect: c-md5
    MD5_Update(&c, data, n); // expect: c-md5
    MD5_Final(out, &c); // expect: c-md5
}
