#include <openssl/evp.h>
#include <openssl/ec.h>

class Keys {
public:
    EVP_PKEY *make() {
        return EVP_PKEY_Q_keygen(nullptr, nullptr, "ML-DSA-65");
    }
};

void Server::start(SSL *ssl, const std::string &groups) {
    SSL_set1_groups_list(ssl, groups.c_str());
    EC_KEY *key = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    EVP_PKEY_CTX *x = EVP_PKEY_CTX_new_from_name(nullptr, "X25519", nullptr);
    RSA_generate_key_ex(rsa, 1024, e, nullptr);
    const EVP_CIPHER *c = EVP_aes_128_gcm();
}
