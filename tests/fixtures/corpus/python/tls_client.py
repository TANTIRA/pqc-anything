"""The client of the partner bank's API, and the keys of the old batch signer."""
import ssl

import rsa
from Crypto.PublicKey import RSA as PyCryptoRSA
from Crypto.PublicKey import ECC


def partner_context(ca_file):
    ctx = ssl.create_default_context(cafile=ca_file)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.set_ecdh_curve("prime256v1")  # expect: tls-groups
    return ctx


def batch_signer_keys():
    return rsa.newkeys(2048)  # expect: python-rsa-lib-newkeys


def sign_batch(batch, private_key):
    return rsa.sign(batch, private_key, "SHA-256")  # expect: python-rsa-lib


def archive_key():
    return PyCryptoRSA.generate(  # expect: python-pycryptodome-rsa-generate
        3072
    )


def import_archive_key(pem_bytes):
    return PyCryptoRSA.import_key(pem_bytes)  # expect: python-pycryptodome-rsa


def device_key():
    return ECC.generate(curve="P-256")  # expect: python-pycryptodome-ecc
