#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/ssl.h>
#include <oqs/oqs.h>
#include <openssl/ec.h>
/* A server that pins its TLS groups and still makes classical keys. */
void setup(SSL_CTX *ctx, const char *alg) {
    SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768:X25519");
    EVP_PKEY *rsa = EVP_RSA_gen(3072);
    EVP_PKEY_CTX *ec = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
    EVP_PKEY *k = EVP_PKEY_Q_keygen(NULL, NULL, alg);
    const EVP_MD *md = EVP_md5();
    const EVP_CIPHER *c = EVP_des_ede3_cbc();
    OQS_KEM *kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);
    OQS_SIG *sig = OQS_SIG_new(alg);
    ECDH_compute_key(out, 32, pub, eckey, NULL);
}
