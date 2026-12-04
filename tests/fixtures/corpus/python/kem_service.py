"""Key exchange and signatures of the settlement service: ML-KEM and ML-DSA beside
X25519 and Ed25519, and AES for stored batches."""
import os

from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
from cryptography.hazmat.primitives.asymmetric.mlkem import (
    MLKEM768PrivateKey,
    MLKEM1024PrivateKey,
)
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class LinkKeys:
    def __init__(self):
        self.kem = MLKEM768PrivateKey.generate()  # expect: python-mlkem-768
        self.classic = x25519.X25519PrivateKey.generate()  # expect: python-x25519
        self.sign = MLDSA65PrivateKey.generate()  # expect: python-mldsa-65
        self.sign_classic = ed25519.Ed25519PrivateKey.generate()  # expect: python-ed25519

    def high_value_kem(self):
        return MLKEM1024PrivateKey.generate()  # expect: python-mlkem-1024


def seal_batch(key, iv, batch):
    enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()  # expect: python-aes
    return enc.update(batch) + enc.finalize()


def seal_legacy(key, iv, batch):
    enc = Cipher(
        algorithms.AES128(key),  # expect: python-aes128
        modes.CTR(iv),
    ).encryptor()
    return enc.update(batch) + enc.finalize()


def seal_record(record):
    key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)
    return key, nonce, AESGCM(key).encrypt(nonce, record, None)
