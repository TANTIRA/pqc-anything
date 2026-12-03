/*
 * Key handling kept for the hardware tokens shipped before 2020. Built against
 * OpenSSL 3 with the deprecated APIs enabled.
 */
#define OPENSSL_SUPPRESS_DEPRECATED
#include <openssl/bn.h>
#include <openssl/rsa.h>
#include <openssl/dsa.h>
#include <openssl/dh.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/ecdh.h>
#include <openssl/des.h>
#include <openssl/evp.h>

RSA *token_rsa_key(void)
{
    RSA *rsa = RSA_new(); // expect: c-rsa
    BIGNUM *e = BN_new();
    BN_set_word(e, RSA_F4);
    if (!RSA_generate_key_ex(rsa, 2048, e, NULL)) { // expect: c-rsa-generate-key-ex
        RSA_free(rsa); // expect: c-rsa
        rsa = NULL;
    }
    BN_free(e);
    return rsa;
}

EVP_PKEY *provisioning_key(void)
{
    return EVP_RSA_gen(4096); // expect: c-evp-rsa-gen
}

DSA *token_dsa_key(void)
{
    DSA *dsa = DSA_new(); // expect: c-dsa
    DSA_generate_parameters_ex(dsa, 2048, NULL, 0, NULL, NULL, NULL); // expect: c-dsa
    DSA_generate_key(dsa); // expect: c-dsa
    return dsa;
}

DH *pairing_dh(void)
{
    DH *dh = DH_new(); // expect: c-dh
    DH_generate_parameters_ex(dh, 2048, DH_GENERATOR_2, NULL); // expect: c-dh
    DH_generate_key(dh); // expect: c-dh
    return dh;
}

int sign_challenge(const unsigned char *dgst, int dlen, unsigned char *sig, unsigned int *siglen)
{
    EC_KEY *key = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1); // expect: c-ecdsa
    int ok = EC_KEY_generate_key(key) // expect: c-ecdsa
             && ECDSA_sign(0, dgst, dlen, sig, siglen, key); // expect: c-ecdsa
    EC_KEY_free(key); // expect: c-ecdsa
    return ok;
}

int pairing_secret(unsigned char *out, const EC_POINT *peer, EC_KEY *mine)
{
    return ECDH_compute_key(out, 32, peer, mine, NULL); // expect: c-ecdh
}

void token_des(const unsigned char *in, unsigned char *out, DES_cblock *k)
{
    DES_key_schedule ks;
    DES_set_key_unchecked(k, &ks); // expect: c-des
    DES_ecb_encrypt((const_DES_cblock *)in, (DES_cblock *)out, &ks, DES_ENCRYPT); // expect: c-des
}

void token_3des(const unsigned char *in, unsigned char *out, long n, DES_key_schedule *k1,
                DES_key_schedule *k2, DES_key_schedule *k3, DES_cblock *iv)
{
    DES_ede3_cbc_encrypt(in, out, n, k1, k2, k3, iv, DES_ENCRYPT); // expect: c-3des
}

const EVP_CIPHER *cipher_for(int version)
{
    switch (version) {
    case 1:
        return EVP_des_cbc(); // expect: c-des
    case 2:
        return EVP_des_ede3_cbc(); // expect: c-3des
    case 3:
        return EVP_rc4(); // expect: c-rc4
    case 4:
        return EVP_aes_128_cbc(); // expect: c-aes-128
    default:
        return EVP_aes_256_gcm();
    }
}

EVP_PKEY_CTX *token_ctx(int kind)
{
    if (kind == 0)
        return EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL); // expect: c-pkey-ctx-new-id-rsa
    if (kind == 1)
        return EVP_PKEY_CTX_new_id(EVP_PKEY_DSA, NULL); // expect: c-pkey-ctx-new-id-dsa
    if (kind == 2)
        return EVP_PKEY_CTX_new_id(EVP_PKEY_DH, NULL); // expect: c-pkey-ctx-new-id-dh
    return EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, NULL); // expect: c-pkey-ctx-new-id-ed25519
}
