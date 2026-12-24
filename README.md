# jwtcheck

Strict verification for HMAC-signed JSON Web Tokens, plus an `inspect`
command that points out risky token settings. Standard library only.

## Why another JWT library

Most JWT vulnerabilities come from verifiers that trust the token's own
header too much:

- **`alg: none`**: the token claims it needs no signature.
- **Algorithm confusion**: the token picks a different algorithm than the
  server expects.
- **Missing expiry checks**: stolen tokens stay valid forever.

`jwtcheck.verify` only accepts algorithms *you* list, always checks `exp`
and `nbf`, and checks `iss` and `aud` when you give them.

## Usage

```python
from jwtcheck import encode, verify

token = encode({"sub": "42", "exp": 1_900_000_000}, key="server-secret", alg="HS256")
claims = verify(token, key="server-secret", algorithms=["HS256"], audience="api")
```

```
python jwtcheck.py inspect <token>
python jwtcheck.py verify <token> --key "$JWT_SECRET" --aud api
```

## Errors

Every failure raises a subclass of `InvalidToken`: `MalformedToken`,
`DisallowedAlgorithm`, `BadSignature`, `ExpiredToken`, `NotYetValid`,
`WrongIssuer`, `WrongAudience`, `MissingClaim`.

## Audit checks

`inspect` decodes a token without verifying it and warns about: `alg:
none`, no `exp`, lifetimes over 24 hours, `kid`/`jku`/`x5u` headers that
can redirect key lookup, and claims that look like they hold secrets.

## Tests

```
python -m pytest
```
