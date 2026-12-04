/*
 * The TLS front end of the ingest daemon. It pins the key-exchange groups it offers
 * and makes a throwaway self-signed certificate when none is configured.
 */
#include <stdio.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/x509.h>

#define CLASSIC_GROUPS "X25519:P-256"

static const char *groups_for(int profile);

SSL_CTX *server_ctx(int profile, const char *operator_groups)
{
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (ctx == NULL)
        return NULL;
    SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);

    if (profile == 0) {
        SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768:X25519:P-256"); // expect: tls-groups
    } else if (profile == 1) {
        SSL_CTX_set1_groups_list(ctx, // expect: tls-groups
                                 "X25519:secp384r1");
    } else if (profile == 2) {
        SSL_CTX_set1_curves_list(ctx, "P-256" ":" "P-384"); // expect: tls-groups
    } else {
        SSL_CTX_set1_groups_list(ctx, operator_groups); // expect: tls-groups
    }
    return ctx;
}

void downgrade_for_legacy_clients(SSL *ssl)
{
    SSL_set1_groups_list(ssl, CLASSIC_GROUPS); // expect: tls-groups
}

EVP_PKEY *self_signed_key(void)
{
    EVP_PKEY *pkey = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)2048); // expect: c-pkey-q-keygen-rsa
    if (pkey == NULL)
        ERR_print_errors_fp(stderr);
    return pkey;
}

EVP_PKEY *ephemeral_ec_key(void)
{
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL); // expect: c-pkey-ctx-new-id-ec
    if (pctx == NULL || EVP_PKEY_keygen_init(pctx) <= 0)
        goto done;
    EVP_PKEY_CTX_set_ec_paramgen_curve_nid(pctx, NID_X9_62_prime256v1);
    EVP_PKEY_keygen(pctx, &pkey);
done:
    EVP_PKEY_CTX_free(pctx);
    return pkey;
}

EVP_PKEY *session_ticket_key(const char *type)
{
    return EVP_PKEY_Q_keygen(NULL, NULL, type); // expect: c-pkey-q-keygen-selection
}

EVP_PKEY *x25519_share(void)
{
    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL); // expect: c-pkey-ctx-new-id-x25519
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_keygen_init(pctx);
    EVP_PKEY_keygen(pctx, &pkey);
    EVP_PKEY_CTX_free(pctx);
    return pkey;
}
