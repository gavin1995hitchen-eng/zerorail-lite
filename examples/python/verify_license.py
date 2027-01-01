#!/usr/bin/env python3
"""ZeroRail Edge — Python 3.12+ Client & ES256 Offline Lease Verifier.

Matches `worker/crypto.ts:canonicalAsymmetricLeaseMessage` byte-for-byte.
Converts raw 64-byte IEEE P1363 `(r || s)` Web Crypto signatures to ASN.1 DER
via `encode_dss_signature(r, s)` before verifying with `cryptography`.

Run self-test (zero setup with uv):
  uv run --with cryptography python examples/python/verify_license.py --self-test
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)

BASE64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")


def _b64url_decode(value: str) -> bytes:
    if not isinstance(value, str) or not BASE64URL_RE.match(value):
        raise ValueError("Invalid base64url encoding")
    padded = value + "=" * ((4 - (len(value) % 4)) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _parse_iso_utc(raw: Any) -> datetime | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    text = raw.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return None
    return dt.astimezone(timezone.utc)


def sanitize_public_jwk(jwk: dict[str, Any]) -> dict[str, str]:
    """Allowlist EC P-256 public JWK fields only — never expose d, key_ops, or ext."""
    if (
        not isinstance(jwk, dict)
        or jwk.get("kty") != "EC"
        or jwk.get("crv") != "P-256"
        or not isinstance(jwk.get("x"), str)
        or not isinstance(jwk.get("y"), str)
    ):
        raise ValueError("Invalid EC P-256 public JWK")
    clean: dict[str, str] = {
        "kty": "EC",
        "crv": "P-256",
        "x": jwk["x"],
        "y": jwk["y"],
    }
    kid = jwk.get("kid")
    if isinstance(kid, str) and kid.strip():
        clean["kid"] = kid.strip()
    if jwk.get("alg") == "ES256":
        clean["alg"] = "ES256"
    if jwk.get("use") == "sig":
        clean["use"] = "sig"
    return clean


def compute_ec_kid(public_jwk: dict[str, Any]) -> str:
    """Exact match with `worker/crypto.ts:computeEcKid`."""
    clean = sanitize_public_jwk(public_jwk)
    thumbprint_input = json.dumps(
        {
            "crv": clean["crv"],
            "kty": clean["kty"],
            "x": clean["x"],
            "y": clean["y"],
        },
        separators=(",", ":"),
    ).encode("utf-8")
    return f"zr-es256-{hashlib.sha256(thumbprint_input).hexdigest()[:16]}"


def canonical_asymmetric_lease_message(payload: dict[str, Any]) -> bytes:
    """Exact v:2 canonical JSON matching `worker/crypto.ts` (zero extra whitespace)."""
    return json.dumps(
        {
            "v": 2,
            "alg": payload["alg"],
            "kid": payload["kid"],
            "tier": payload["tier"],
            "env": payload["env"],
            "keyHint": payload["keyHint"],
            "instanceId": payload["instanceId"],
            "issuedAt": payload["issuedAt"],
            "graceUntil": payload["graceUntil"],
        },
        separators=(",", ":"),
    ).encode("utf-8")


def verify_offline_lease(
    public_key_jwk: dict[str, Any],
    lease_payload: dict[str, Any],
    signature_b64u: str,
    now_dt: datetime | None = None,
) -> dict[str, Any]:
    """Verify a ZeroRail Edge ES256 offline lease using ONLY the public P-256 JWK."""
    if not isinstance(lease_payload, dict):
        return {"valid": False, "reason": "invalid_payload"}
    if lease_payload.get("alg") != "ES256":
        return {"valid": False, "reason": "unsupported_alg"}

    current = (now_dt or datetime.now(timezone.utc)).astimezone(timezone.utc)
    expires = _parse_iso_utc(lease_payload.get("graceUntil"))
    if expires is None or expires <= current:
        return {"valid": False, "reason": "lease_expired"}

    issued = _parse_iso_utc(lease_payload.get("issuedAt"))
    if issued is None or issued > expires:
        return {"valid": False, "reason": "invalid_issued_at"}

    try:
        clean_jwk = sanitize_public_jwk(public_key_jwk)
    except ValueError:
        return {"valid": False, "reason": "invalid_public_key"}

    if "kid" in clean_jwk and clean_jwk["kid"] != lease_payload.get("kid"):
        return {"valid": False, "reason": "kid_mismatch"}

    try:
        raw_sig = _b64url_decode(str(signature_b64u).strip())
    except ValueError:
        return {"valid": False, "reason": "invalid_signature_encoding"}

    if len(raw_sig) != 64:
        return {"valid": False, "reason": "invalid_signature_length"}

    try:
        x_bytes = _b64url_decode(clean_jwk["x"])
        y_bytes = _b64url_decode(clean_jwk["y"])
        if len(x_bytes) != 32 or len(y_bytes) != 32:
            return {"valid": False, "reason": "invalid_public_key"}
        pub_key = ec.EllipticCurvePublicNumbers(
            int.from_bytes(x_bytes, "big"),
            int.from_bytes(y_bytes, "big"),
            ec.SECP256R1(),
        ).public_key()
        r = int.from_bytes(raw_sig[:32], "big")
        s = int.from_bytes(raw_sig[32:], "big")
        der_sig = encode_dss_signature(r, s)
        message = canonical_asymmetric_lease_message(lease_payload)
        pub_key.verify(der_sig, message, ec.ECDSA(hashes.SHA256()))
        return {"valid": True}
    except InvalidSignature:
        return {"valid": False, "reason": "signature_mismatch"}
    except (KeyError, ValueError, TypeError):
        return {"valid": False, "reason": "verify_error"}


def _request_json(
    url: str,
    *,
    method: str = "GET",
    payload: dict[str, Any] | None = None,
    timeout: float = 15.0,
) -> tuple[int, dict[str, Any]]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as err:
        raw = err.read().decode("utf-8", errors="replace")
        try:
            body = json.loads(raw) if raw else {}
        except json.JSONDecodeError:
            body = {"ok": False, "error": raw or f"HTTP {err.code}"}
        return err.code, body


def _base(base_url: str) -> str:
    return base_url.strip().rstrip("/")


def fetch_public_key(base_url: str, *, timeout: float = 15.0) -> tuple[int, dict[str, Any]]:
    status, body = _request_json(f"{_base(base_url)}/api/license/public-key", timeout=timeout)
    if status == 200 and isinstance(body.get("publicKeyJwk"), dict):
        body["publicKeyJwk"] = sanitize_public_jwk(body["publicKeyJwk"])
    return status, body


def activate_license(
    base_url: str,
    license_key: str,
    instance_id: str,
    instance_name: str = "Python Client",
    *,
    timeout: float = 15.0,
) -> tuple[int, dict[str, Any]]:
    return _request_json(
        f"{_base(base_url)}/api/license/activate",
        method="POST",
        payload={
            "licenseKey": license_key,
            "instanceId": instance_id,
            "instanceName": instance_name,
        },
        timeout=timeout,
    )


def validate_license(
    base_url: str,
    license_key: str,
    instance_id: str,
    *,
    timeout: float = 15.0,
) -> tuple[int, dict[str, Any]]:
    return _request_json(
        f"{_base(base_url)}/api/license/validate",
        method="POST",
        payload={"licenseKey": license_key, "instanceId": instance_id},
        timeout=timeout,
    )


def deactivate_license(
    base_url: str,
    license_key: str,
    instance_id: str,
    *,
    timeout: float = 15.0,
) -> tuple[int, dict[str, Any]]:
    return _request_json(
        f"{_base(base_url)}/api/license/deactivate",
        method="POST",
        payload={"licenseKey": license_key, "instanceId": instance_id},
        timeout=timeout,
    )


def _generate_ephemeral_pair() -> tuple[ec.EllipticCurvePrivateKey, dict[str, str], dict[str, str]]:
    priv_key = ec.generate_private_key(ec.SECP256R1())
    pub_nums = priv_key.public_key().public_numbers()
    priv_nums = priv_key.private_numbers()
    base_pub = {
        "kty": "EC",
        "crv": "P-256",
        "x": _b64url_encode(pub_nums.x.to_bytes(32, "big")),
        "y": _b64url_encode(pub_nums.y.to_bytes(32, "big")),
    }
    kid = compute_ec_kid(base_pub)
    public_jwk = {**base_pub, "kid": kid, "alg": "ES256", "use": "sig"}
    private_jwk = {
        **public_jwk,
        "d": _b64url_encode(priv_nums.private_value.to_bytes(32, "big")),
        "ext": "true",
    }
    return priv_key, private_jwk, public_jwk


def _sign_p1363_b64u(priv_key: ec.EllipticCurvePrivateKey, message: bytes) -> str:
    der_sig = priv_key.sign(message, ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der_sig)
    raw = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    return _b64url_encode(raw)


def _run_self_test() -> int:
    priv_a, raw_priv_jwk_a, pub_jwk_a = _generate_ephemeral_pair()
    _, _, pub_jwk_b = _generate_ephemeral_pair()

    # Sanitizer must strip d, key_ops, ext
    sanitized = sanitize_public_jwk({**raw_priv_jwk_a, "key_ops": ["sign"]})
    assert "d" not in sanitized
    assert "key_ops" not in sanitized
    assert "ext" not in sanitized
    assert sanitized["kid"] == pub_jwk_a["kid"]

    now_dt = datetime(2027, 1, 15, 12, 0, 0, tzinfo=timezone.utc)
    expires_dt = datetime(2027, 1, 18, 12, 0, 0, tzinfo=timezone.utc)
    payload: dict[str, Any] = {
        "tier": "pro",
        "env": "live",
        "keyHint": "ZRLIVE...9999",
        "instanceId": "macbook-pro-1",
        "issuedAt": now_dt.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
        "graceUntil": expires_dt.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
        "alg": "ES256",
        "kid": pub_jwk_a["kid"],
    }

    canonical = canonical_asymmetric_lease_message(payload)
    assert b": " not in canonical, "Canonical JSON must not contain extra whitespace"
    assert canonical.startswith(b'{"v":2,"alg":"ES256","kid":')

    sig_b64u = _sign_p1363_b64u(priv_a, canonical)
    raw_sig = _b64url_decode(sig_b64u)
    assert len(raw_sig) == 64

    # 1. Valid lease passes
    assert verify_offline_lease(pub_jwk_a, payload, sig_b64u, now_dt=now_dt) == {"valid": True}

    # 2. Expired lease fails
    after_expiry = datetime(2027, 1, 18, 12, 0, 1, tzinfo=timezone.utc)
    assert verify_offline_lease(pub_jwk_a, payload, sig_b64u, now_dt=after_expiry) == {
        "valid": False,
        "reason": "lease_expired",
    }

    # 3. Tampered payload fails
    assert verify_offline_lease(pub_jwk_a, {**payload, "tier": "team"}, sig_b64u, now_dt=now_dt) == {
        "valid": False,
        "reason": "signature_mismatch",
    }

    # 4. Tampered signature byte fails
    flipped = bytearray(raw_sig)
    flipped[0] ^= 0xFF
    assert verify_offline_lease(pub_jwk_a, payload, _b64url_encode(bytes(flipped)), now_dt=now_dt) == {
        "valid": False,
        "reason": "signature_mismatch",
    }

    # 5. Mismatched kid fails
    assert verify_offline_lease(pub_jwk_b, payload, sig_b64u, now_dt=now_dt) == {
        "valid": False,
        "reason": "kid_mismatch",
    }

    # 6. Wrong public key (without kid) fails cryptographically
    wrong_no_kid = {k: v for k, v in pub_jwk_b.items() if k != "kid"}
    assert verify_offline_lease(wrong_no_kid, payload, sig_b64u, now_dt=now_dt) == {
        "valid": False,
        "reason": "signature_mismatch",
    }

    # 7. Wrong signature length fails
    assert verify_offline_lease(pub_jwk_a, payload, _b64url_encode(raw_sig[:63]), now_dt=now_dt) == {
        "valid": False,
        "reason": "invalid_signature_length",
    }

    # 8. issuedAt > graceUntil fails
    bad_issued = {**payload, "issuedAt": "2027-01-19T00:00:00.000Z"}
    assert verify_offline_lease(pub_jwk_a, bad_issued, sig_b64u, now_dt=now_dt) == {
        "valid": False,
        "reason": "invalid_issued_at",
    }

    print(
        json.dumps(
            {
                "ok": True,
                "selfTest": "passed",
                "checks": 8,
                "alg": "ES256",
                "kid": pub_jwk_a["kid"],
            }
        )
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="ZeroRail Edge Python ES256 offline lease verifier.")
    parser.add_argument("--self-test", action="store_true", help="Run ephemeral ES256 verification self-tests.")
    args = parser.parse_args(argv)
    if args.self_test:
        return _run_self_test()
    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
