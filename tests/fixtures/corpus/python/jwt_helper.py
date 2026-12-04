"""Signs and checks the session tokens of the account service.

The signing key is made at start-up or read from the path in TOKEN_KEY_PATH.
"""
import os

import jwt
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding
from cryptography.hazmat.primitives.asymmetric import rsa as _rsa

ALGORITHM = "RS256"  # expect: screen-RSA


def load_or_make_key():
    path = os.environ.get("TOKEN_KEY_PATH")
    if path:
        with open(path, "rb") as f:
            return serialization.load_pem_private_key(f.read(), password=None)
    return _rsa.generate_private_key(  # expect: python-rsa-generate-private-key
        public_exponent=65537,
        key_size=3072,
    )


def issue(claims, key):
    return jwt.encode(claims, key, algorithm=ALGORITHM)


def check(token, public_key):
    return jwt.decode(token, public_key, algorithms=["RS256", "ES256"])  # expect: screen-RSA, screen-ECDSA


def sign_webhook(key, body):
    return key.sign(
        body,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256(),
    )


def verify_partner(public_numbers_n, public_numbers_e, body, sig):
    pub = _rsa.RSAPublicNumbers(public_numbers_e, public_numbers_n).public_key()  # expect: python-rsa
    pub.verify(sig, body, padding.PKCS1v15(), hashes.SHA256())


def device_key():
    return ec.generate_private_key(ec.SECP256R1())  # expect: python-ec


def device_token(claims, key):
    return jwt.encode(claims, key, algorithm="ES256")  # expect: screen-ECDSA


def shared_secret(own, peer_public):
    return own.exchange(
        ec.ECDH(),  # expect: python-ec-ecdh
        peer_public,
    )
