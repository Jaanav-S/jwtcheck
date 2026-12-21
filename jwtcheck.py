"""Strict HMAC JWT encoding, verification and auditing."""

import argparse
import base64
import hashlib
import hmac
import json
import sys
import time

HASHES = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}
MAX_LIFETIME = 24 * 3600
SENSITIVE_CLAIMS = ("password", "passwd", "secret", "ssn", "credit_card", "api_key")


class InvalidToken(Exception):
    pass


class MalformedToken(InvalidToken):
    pass


class DisallowedAlgorithm(InvalidToken):
    pass


class BadSignature(InvalidToken):
    pass


class ExpiredToken(InvalidToken):
    pass


class NotYetValid(InvalidToken):
    pass


class WrongIssuer(InvalidToken):
    pass


class WrongAudience(InvalidToken):
    pass


class MissingClaim(InvalidToken):
    pass


def b64url_encode(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def b64url_decode(text):
    if not isinstance(text, str) or any(c in text for c in "=+/"):
        raise MalformedToken("segment is not base64url")
    try:
        return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except ValueError as err:
        raise MalformedToken("segment is not base64url") from err


def sign(signing_input, key, alg):
    return hmac.new(key.encode() if isinstance(key, str) else key, signing_input, HASHES[alg]).digest()


def encode(payload, key, alg="HS256", headers=None):
    if alg not in HASHES:
        raise DisallowedAlgorithm(f"cannot sign with {alg}")
    header = {"alg": alg, "typ": "JWT", **(headers or {})}
    parts = [b64url_encode(json.dumps(p, separators=(",", ":")).encode()) for p in (header, payload)]
    signing_input = ".".join(parts).encode()
    return ".".join(parts + [b64url_encode(sign(signing_input, key, alg))])


def decode_unverified(token):
    """Split and decode a token WITHOUT checking it. Only for inspection."""
    parts = token.strip().split(".")
    if len(parts) != 3:
        raise MalformedToken("a JWT has exactly three dot-separated parts")
    try:
        header = json.loads(b64url_decode(parts[0]))
        payload = json.loads(b64url_decode(parts[1]))
    except ValueError as err:
        raise MalformedToken("header or payload is not JSON") from err
    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise MalformedToken("header and payload must be JSON objects")
    return header, payload, parts
