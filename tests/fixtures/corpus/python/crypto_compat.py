"""One place for the hash and key helpers the reports share."""
from hashlib import md5 as legacy_digest  # expect: python-hashlib-md5
from cryptography.hazmat.primitives.asymmetric.rsa import (  # expect: python-rsa-generate-private-key
    generate_private_key as new_report_key,
)

__all__ = ["legacy_digest", "new_report_key"]
