#include <openssl/evp.h>
#include <string>

// RSA keys are made elsewhere: RSA_new(), EVP_md5().
namespace app {
int rsa_like(int x) { return x + 1; }

std::string Digest::name() const {
    const EVP_MD *md = EVP_sha256();
    const EVP_CIPHER *c = EVP_aes_256_gcm();
    return std::to_string(rsa_like(2));
}
}
