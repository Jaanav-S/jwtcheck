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
