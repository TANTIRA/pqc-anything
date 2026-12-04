"""Hashes kept for records of the old account system."""
import hashlib
from hashlib import md5 as _md5, sha1

from cryptography.hazmat.primitives import hashes


def avatar_path(email):
    digest = hashlib.md5(email.strip().lower().encode()).hexdigest()  # expect: python-hashlib-md5
    return f"/avatars/{digest}.png"


def legacy_id(record):
    return _md5(record).hexdigest()  # expect: python-hashlib-md5


def etag(body):
    h = sha1()  # expect: python-hashlib-sha1
    h.update(body)
    return h.hexdigest()


def git_blob_id(data):
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()  # expect: python-hashlib-sha1


def digest_for(name, data):
    return hashlib.new(name, data).hexdigest()  # expect: python-hashlib-new


def checksum(data):
    return hashlib.new("md5", data, usedforsecurity=False).hexdigest()  # expect: screen-MD5


def hash_algorithm(name):
    return getattr(hashes, name.upper())()  # expect: python-getattr-hashes


def stdlib_hash(name):
    return getattr(hashlib, name)  # expect: python-getattr-hashlib
