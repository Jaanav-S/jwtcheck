import json

import pytest

import jwtcheck as jc

KEY = "server-secret"
NOW = 1_800_000_000


def token(payload=None, **kw):
    return jc.encode({"sub": "42", "exp": NOW + 600, **(payload or {})}, KEY, **kw)
