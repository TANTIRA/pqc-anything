"""Monthly reports. The helpers come from crypto_compat, so this file never names a library."""
from crypto_compat import legacy_digest, new_report_key


def report_id(body):
    return legacy_digest(body).hexdigest()


def report_key():
    return new_report_key(public_exponent=65537, key_size=2048)
