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
