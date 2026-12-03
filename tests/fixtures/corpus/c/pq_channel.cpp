// The post-quantum channel between the sensor gateway and the collector.
// liboqs carries the KEM and the signature; OpenSSL 3.5 carries the TLS side.
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

#include <oqs/oqs.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>

namespace gateway {

struct KemDeleter {
    void operator()(OQS_KEM *k) const { OQS_KEM_free(k); }
};
using KemPtr = std::unique_ptr<OQS_KEM, KemDeleter>;

class Channel {
public:
    explicit Channel(const std::string &kem_name) : kem_name_(kem_name) {}

    KemPtr default_kem() const
    {
        return KemPtr(OQS_KEM_new(OQS_KEM_alg_ml_kem_768)); // expect: c-oqs-ml-kem-768
    }

    KemPtr configured_kem() const
    {
        return KemPtr(OQS_KEM_new(kem_name_.c_str())); // expect: c-oqs-kem-selection
    }

    KemPtr legacy_kem() const
    {
        // Kept for collectors still on liboqs 0.9.
        return KemPtr(OQS_KEM_new(OQS_KEM_alg_kyber_768)); // expect: c-oqs-kyber-768
    }

    OQS_SIG *signer() const
    {
        OQS_SIG *sig = OQS_SIG_new(OQS_SIG_alg_ml_dsa_65); // expect: c-oqs-ml-dsa-65
        if (sig == nullptr)
            throw std::runtime_error("ML-DSA-65 not enabled in liboqs");
        return sig;
    }

    OQS_SIG *root_signer() const
    {
        return OQS_SIG_new("ML-DSA-87"); // expect: c-oqs-ml-dsa-87
    }

    EVP_PKEY *openssl_kem_key() const
    {
        EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(nullptr, "ML-KEM-768", nullptr); // expect: c-pkey-from-name-ml-kem-768
        EVP_PKEY *key = nullptr;
        EVP_PKEY_keygen_init(ctx);
        EVP_PKEY_generate(ctx, &key);
        EVP_PKEY_CTX_free(ctx);
        return key;
    }

    EVP_PKEY *openssl_identity() const
    {
        return EVP_PKEY_Q_keygen(nullptr, nullptr, "ML-DSA-44"); // expect: c-pkey-q-keygen-ml-dsa-44
    }

    EVP_PKEY *fallback_identity() const
    {
        return EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256"); // expect: c-pkey-q-keygen-ec
    }

    EVP_PKEY_CTX *named_ctx(const std::string &name) const
    {
        return EVP_PKEY_CTX_new_from_name(nullptr, name.c_str(), nullptr); // expect: c-pkey-from-name-selection
    }

    void pin_groups(SSL_CTX *ctx) const
    {
        SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768"); // expect: tls-groups
    }

    void pin_groups(SSL *ssl, const std::string &groups) const
    {
        SSL_set1_groups_list(ssl, groups.c_str()); // expect: tls-groups
    }

    const EVP_MD *checksum_md() const
    {
        return ::EVP_md5(); // expect: c-md5
    }

private:
    std::string kem_name_;
};

} // namespace gateway
