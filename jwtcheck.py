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


def verify(token, key, algorithms, issuer=None, audience=None, leeway=0, now=None, require=("exp",)):
    """Verify a token and return its claims, or raise an InvalidToken subclass."""
    if not algorithms:
        raise ValueError("pass the algorithms you expect, e.g. ['HS256']")
    header, payload, parts = decode_unverified(token)

    # Decide the algorithm from our allow-list, never from the token alone.
    alg = header.get("alg")
    if alg not in algorithms or alg not in HASHES:
        raise DisallowedAlgorithm(f"algorithm {alg!r} is not allowed")
    expected = sign(f"{parts[0]}.{parts[1]}".encode(), key, alg)
    if not hmac.compare_digest(expected, b64url_decode(parts[2])):
        raise BadSignature("signature does not match")

    check_claims(payload, issuer, audience, leeway, now, require)
    return payload


def check_claims(payload, issuer, audience, leeway, now, require):
    now = time.time() if now is None else now
    for claim in require:
        if claim not in payload:
            raise MissingClaim(f"missing required claim {claim!r}")
    for claim in ("exp", "nbf", "iat"):
        if claim in payload and not isinstance(payload[claim], (int, float)):
            raise MalformedToken(f"{claim} must be a number")
    if "exp" in payload and now > payload["exp"] + leeway:
        raise ExpiredToken("token has expired")
    if "nbf" in payload and now < payload["nbf"] - leeway:
        raise NotYetValid("token is not valid yet")
    if issuer is not None and payload.get("iss") != issuer:
        raise WrongIssuer(f"issuer {payload.get('iss')!r} is not {issuer!r}")
    if audience is not None:
        aud = payload.get("aud")
        audiences = aud if isinstance(aud, list) else [aud]
        if audience not in audiences:
            raise WrongAudience(f"token is not meant for {audience!r}")


def audit(token, now=None):
    """Return a list of (severity, message) findings about a token's settings."""
    now = time.time() if now is None else now
    header, payload, parts = decode_unverified(token)
    findings = []
    alg = str(header.get("alg", ""))
    if alg.lower() == "none" or not parts[2]:
        findings.append(("high", "unsigned token (alg none or empty signature)"))
    elif alg not in HASHES:
        findings.append(("info", f"algorithm {alg} is not HMAC; this tool can't verify it"))
    for name in ("jku", "x5u", "jwk"):
        if name in header:
            findings.append(("high", f"header {name!r} lets the token choose where its key comes from"))
    if "kid" in header:
        findings.append(("medium", "header 'kid' must be matched against a fixed key list, never used as a path"))
    if "exp" not in payload:
        findings.append(("high", "no 'exp' claim: the token never expires"))
    else:
        start = payload.get("iat", payload.get("nbf", now))
        if isinstance(payload["exp"], (int, float)) and isinstance(start, (int, float)):
            if payload["exp"] - start > MAX_LIFETIME:
                hours = (payload["exp"] - start) / 3600
                findings.append(("medium", f"lifetime is {hours:.0f} hours; prefer short-lived tokens"))
            if payload["exp"] < now:
                findings.append(("info", "token is expired"))
    for claim in payload:
        if any(word in claim.lower() for word in SENSITIVE_CLAIMS):
            findings.append(("high", f"claim {claim!r} looks sensitive; JWT payloads are readable by anyone"))
    return findings


def main(argv=None):
    parser = argparse.ArgumentParser(description="Inspect and verify JWTs")
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("inspect", help="decode without verifying and audit settings")
    p.add_argument("token")
    p = sub.add_parser("verify", help="verify signature and claims")
    p.add_argument("token")
    p.add_argument("--key", required=True)
    p.add_argument("--alg", action="append", default=None, help="allowed algorithm (default HS256)")
    p.add_argument("--iss")
    p.add_argument("--aud")
    args = parser.parse_args(argv)

    try:
        if args.command == "inspect":
            header, payload, _ = decode_unverified(args.token)
            print("Header: ", json.dumps(header, indent=2))
            print("Payload:", json.dumps(payload, indent=2))
            for severity, message in audit(args.token):
                print(f"[{severity.upper()}] {message}")
            return 0
        claims = verify(args.token, args.key, args.alg or ["HS256"], args.iss, args.aud)
        print("valid:", json.dumps(claims))
        return 0
    except InvalidToken as err:
        print(f"invalid: {type(err).__name__}: {err}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
