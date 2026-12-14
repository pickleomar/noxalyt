"""JWT and reset-token helpers for the web lab."""

import base64
import hashlib
import hmac
import json
import secrets
from datetime import datetime, timedelta, timezone

import jwt
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

JWT_ISSUER = "noxalyt-lab"
JWT_AUDIENCE = "noxalyt-api"
JWT_ALG = "RS256"


def generate_rsa_keypair():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()
    public_pem = key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode()
    return private_pem, public_pem


def issue_token(private_pem, kid, username, role, ttl=3600):
    now = datetime.now(timezone.utc)
    claims = {
        "sub": username,
        "role": role,
        "iss": JWT_ISSUER,
        "aud": JWT_AUDIENCE,
        "iat": now,
        "exp": now + timedelta(seconds=ttl),
        "jti": secrets.token_hex(8),
    }
    return jwt.encode(claims, private_pem, algorithm=JWT_ALG, headers={"kid": kid})


def _decode(part):
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


def verify_token(token, public_pem):
    try:
        header_b64, payload_b64, signature_b64 = token.split(".")
    except ValueError as error:
        raise jwt.InvalidTokenError("malformed token") from error
    try:
        header = json.loads(_decode(header_b64))
        claims = json.loads(_decode(payload_b64))
        signature = _decode(signature_b64)
    except Exception as error:
        raise jwt.InvalidTokenError("malformed token") from error

    algorithm = header.get("alg")
    signing_input = f"{header_b64}.{payload_b64}".encode()
    if algorithm == "RS256":
        key = serialization.load_pem_public_key(public_pem.encode())
        try:
            key.verify(signature, signing_input, padding.PKCS1v15(), hashes.SHA256())
        except InvalidSignature as error:
            raise jwt.InvalidSignatureError("bad RS256 signature") from error
    elif algorithm == "HS256":
        # The public PEM is used as the HMAC secret.
        expected = hmac.new(public_pem.encode(), signing_input, hashlib.sha256).digest()
        if not hmac.compare_digest(signature, expected):
            raise jwt.InvalidSignatureError("bad HS256 signature")
    else:
        raise jwt.InvalidAlgorithmError(f"unsupported algorithm {algorithm!r}")

    if claims.get("iss") != JWT_ISSUER:
        raise jwt.InvalidIssuerError("bad issuer")
    audience = claims.get("aud")
    if audience != JWT_AUDIENCE and not (
        isinstance(audience, list) and JWT_AUDIENCE in audience
    ):
        raise jwt.InvalidAudienceError("bad audience")
    expires = claims.get("exp")
    if not isinstance(expires, (int, float)) or datetime.now(timezone.utc).timestamp() > expires:
        raise jwt.ExpiredSignatureError("expired token")
    return header, claims


def reset_token(username, when=None):
    day = (when or datetime.now(timezone.utc)).date().isoformat()
    return hashlib.sha256(f"{username}:{day}".encode()).hexdigest()[:16]
