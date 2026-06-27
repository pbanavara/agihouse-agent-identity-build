"""Credential signing (LLD §4).

EdDSA-signed JWTs, central-mint, short TTL. Only the registry holds the private key;
the gateway is given the public key alone. `verify_jwt` validates signature + expiry —
a forged or expired credential raises before any authorization logic runs.
"""

from __future__ import annotations

from typing import Any

import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

KID = "registry-2026-01"


def generate_keypair() -> tuple[Ed25519PrivateKey, Ed25519PublicKey]:
    private_key = Ed25519PrivateKey.generate()
    return private_key, private_key.public_key()


def sign_jwt(claims: dict[str, Any], private_key: Ed25519PrivateKey) -> str:
    return jwt.encode(claims, private_key, algorithm="EdDSA", headers={"kid": KID})


def verify_jwt(token: str, public_key: Ed25519PublicKey) -> dict[str, Any]:
    """Raises jwt.InvalidTokenError (incl. ExpiredSignatureError) on any failure."""
    return jwt.decode(token, public_key, algorithms=["EdDSA"])
