"""
Signature verification utilities for the FMagenticL client SDK.

Verifies Ed25519 cryptographic signatures on snapshot distributions, deltas,
and individual patch payloads to ensure authenticity and integrity before
ingestion into local cache memory.
"""

import base64
import json
import os
import hashlib
import hmac
from datetime import datetime, timezone
from typing import Optional, Dict, Any

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.exceptions import InvalidSignature
    CRYPTOGRAPHY_AVAILABLE = True
except ImportError:
    CRYPTOGRAPHY_AVAILABLE = False
    Ed25519PublicKey = None
    InvalidSignature = Exception

from fmagenticl.client.config import FMAGENTICL_PUBLIC_KEY
from fmagenticl.client.jcs import jcs_bytes

V3_SIG_DOMAIN = b"fmagenticl:v3:sig:"
V3_SNAPSHOT_DOMAIN = b"fmagenticl:v3:snapshot:"


import functools

_KEYRING_CACHE: Dict[str, tuple[int, Dict[str, Dict[str, Any]]]] = {}


def load_keyring(keyring_path: Optional[str] = None) -> Dict[str, Dict[str, Any]]:
    """Load keyring.json mapping kid -> {public_key_b64, status, ...} (mtime-cached)."""
    if not keyring_path:
        keyring_path = os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            "data",
            "keyring.json",
        )
    if not os.path.isfile(keyring_path):
        return {}
    try:
        resolved = os.path.abspath(keyring_path)
        mtime_ns = os.stat(resolved).st_mtime_ns
        cached = _KEYRING_CACHE.get(resolved)
        if cached and cached[0] == mtime_ns:
            return cached[1]
        with open(resolved, "r", encoding="utf-8") as f:
            data = json.load(f)
        keys = data.get("keys", {}) if isinstance(data, dict) else {}
        result = keys if isinstance(keys, dict) else {}
        _KEYRING_CACHE[resolved] = (mtime_ns, result)
        return result
    except Exception:
        return {}


def resolve_public_key_for_kid(
    kid: Optional[str],
    keyring: Optional[Dict[str, Dict[str, Any]]] = None,
    fallback_public_key_b64: Optional[str] = None,
    allow_retired: bool = False,
) -> Optional[str]:
    """Resolve public key for kid. Unconditionally returns None on revoked or unknown kid."""
    if keyring and kid:
        entry = keyring.get(kid)
        if not isinstance(entry, dict):
            return None
        status = str(entry.get("status", "")).lower()
        if status == "revoked":
            return None
        if status == "active" or (allow_retired and status == "retired"):
            return entry.get("public_key_b64")
        return None
    if keyring and not kid:
        return None
    return fallback_public_key_b64 or FMAGENTICL_PUBLIC_KEY


def canonical_json_bytes(data: Any) -> bytes:
    """Deterministic UTF-8 JSON representation for cryptographic signing."""
    return json.dumps(data, sort_keys=True, separators=(',', ':')).encode('utf-8')


def compute_payload_hash(remediation: Any) -> str:
    """
    Computes a deterministic SHA-256 hex digest over canonical UTF-8 JSON
    representation of the actionable remediation payload.
    """
    if not isinstance(remediation, dict):
        raise TypeError(f"remediation payload must be a dict, got {type(remediation).__name__}")
    payload_bytes = canonical_json_bytes(remediation)
    return hashlib.sha256(payload_bytes).hexdigest()


@functools.lru_cache(maxsize=16)
def _decode_ed25519_public_key(key_b64: str) -> Optional[Any]:
    if not CRYPTOGRAPHY_AVAILABLE:
        return None
    try:
        pub_bytes = base64.b64decode(key_b64)
        if len(pub_bytes) != 32:
            return None
        return Ed25519PublicKey.from_public_bytes(pub_bytes)
    except Exception:
        return None


def verify_signature(
    payload_bytes: bytes,
    signature_b64: str,
    public_key_b64: Optional[str] = None,
) -> bool:
    """
    Verifies an Ed25519 signature over the provided payload bytes.

    Args:
        payload_bytes: Raw bytes of the payload (e.g. snapshot JSON).
        signature_b64: Base64-encoded Ed25519 signature string.
        public_key_b64: Base64-encoded raw 32-byte Ed25519 public key.
                        Defaults to FMAGENTICL_PUBLIC_KEY from config.

    Returns:
        True if the signature is authentic and valid; False otherwise.
    """
    if not CRYPTOGRAPHY_AVAILABLE:
        return False

    key_str = public_key_b64 or FMAGENTICL_PUBLIC_KEY
    if not key_str or not signature_b64:
        return False

    try:
        pub_key = _decode_ed25519_public_key(key_str.strip())
        if pub_key is None:
            return False
        sig_bytes = base64.b64decode(signature_b64.strip())
        if len(sig_bytes) != 64:
            return False

        pub_key.verify(sig_bytes, payload_bytes)
        return True
    except (ValueError, InvalidSignature, Exception):
        return False


def verify_patch_signature(
    patch: Dict[str, Any],
    public_key_b64: Optional[str] = None,
    require_signature: bool = True,
) -> bool:
    """
    Verify the Ed25519 cryptographic authenticity of a resolved patch.

    STRICT INVARIANT:
    Returns True ONLY when an authentic Ed25519 signature ('signature' or 'ed25519_sig')
    is present on the patch and passes Ed25519PublicKey.verify() against the canonical
    JSON payload. Never returns True on unsigned payloads or shape-only checks.
    """
    if not isinstance(patch, dict):
        return False

    sig_b64 = patch.get("signature") or patch.get("ed25519_sig")
    if not sig_b64:
        return False

    clean_patch = {
        k: v
        for k, v in patch.items()
        if k not in ("signature", "ed25519_sig", "signature_verified", "fingerprint_verified", "staleness_warning")
    }
    payload_bytes = canonical_json_bytes(clean_patch)
    return verify_signature(payload_bytes, sig_b64, public_key_b64)


def verify_patch_envelope(
    patch: Dict[str, Any],
    expected_fingerprint: Optional[str] = None,
    public_key_b64: Optional[str] = None,
    enforce_expiry: bool = True,
) -> bool:
    """
    Verifies a TUF-compliant signed manifest envelope on a patch payload.
    Cryptographically binds the target error query fingerprint to the
    executable remediation payload hash.

    STRICT INVARIANT:
    Returns True ONLY when an authentic Ed25519 signature verifies the manifest
    and all integrity checks (target fingerprint, payload hash, expiration) pass.
    Never returns True on unsigned payloads or tampered hashes.
    """
    if not isinstance(patch, dict):
        return False

    manifest = patch.get("manifest")
    if not isinstance(manifest, dict):
        return False

    # Prefer manifest-scoped signature (allows dual-signed v1+v2 patches); fall back to top-level for legacy test envelopes
    sig_b64 = manifest.get("ed25519_sig") or manifest.get("signature")
    if not sig_b64:
        sig_b64 = patch.get("signature") or patch.get("ed25519_sig")
    if not sig_b64:
        return False

    # 1. Target fingerprint check
    raw_target = manifest.get("target_fingerprint")
    if not raw_target:
        return False
    manifest_target_fp = str(raw_target).replace("sha256:", "").strip().lower()
    if len(manifest_target_fp) != 64 or not all(c in "0123456789abcdef" for c in manifest_target_fp):
        return False

    if expected_fingerprint:
        clean_expected = str(expected_fingerprint).replace("sha256:", "").strip().lower()
        if not hmac.compare_digest(manifest_target_fp, clean_expected):
            return False

    patch_fp = patch.get("fingerprint")
    if patch_fp:
        clean_patch_fp = str(patch_fp).replace("sha256:", "").strip().lower()
        if not hmac.compare_digest(clean_patch_fp, manifest_target_fp):
            return False

    # 2. Payload hash check
    remediation = patch.get("remediation")
    if not isinstance(remediation, dict):
        remediation = patch.get("resolution_patch")
    if not isinstance(remediation, dict):
        remediation = {
            k: v for k, v in patch.items()
            if k not in (
                "manifest", "signature", "ed25519_sig", "fingerprint",
                "signature_verified", "fingerprint_verified", "staleness_warning",
                "environment", "failure"
            )
        }

    manifest_version = manifest.get("manifest_version", 2)
    try:
        if manifest_version >= 3:
            clean_full = {
                k: v for k, v in patch.items()
                if k not in (
                    "manifest", "signature", "ed25519_sig",
                    "signature_verified", "fingerprint_verified", "staleness_warning",
                )
            }
            computed_hash = hashlib.sha256(jcs_bytes(clean_full)).hexdigest()
        else:
            computed_hash = compute_payload_hash(remediation)
    except TypeError:
        return False

    manifest_payload_hash = str(manifest.get("payload_hash") or "").replace("sha256:", "").strip().lower()
    if not hmac.compare_digest(manifest_payload_hash, computed_hash):
        return False

    # 3. Mandatory validity timestamp check
    valid_until_str = manifest.get("valid_until")
    if not valid_until_str:
        return False
    try:
        dt_str = str(valid_until_str).replace("Z", "+00:00")
        expiry = datetime.fromisoformat(dt_str)
        if expiry.tzinfo is None:
            expiry = expiry.replace(tzinfo=timezone.utc)
        if enforce_expiry and datetime.now(timezone.utc) > expiry:
            return False
    except Exception:
        return False

    # 4. Ed25519 signature verification over canonical manifest bytes (v3 JCS domain-separated or v2 legacy)
    manifest_version = manifest.get("manifest_version", 2)
    resolved_key = public_key_b64
    kid = manifest.get("kid")
    if manifest_version >= 3:
        if resolved_key is None:
            keyring = load_keyring()
            if keyring:
                resolved_key = resolve_public_key_for_kid(
                    kid, keyring=keyring, fallback_public_key_b64=None, allow_retired=not enforce_expiry
                )
                if not resolved_key:
                    return False
        clean_manifest = {k: v for k, v in manifest.items() if k not in ("signature", "ed25519_sig")}
        manifest_bytes = V3_SIG_DOMAIN + jcs_bytes(clean_manifest)
        return verify_signature(manifest_bytes, sig_b64, public_key_b64=resolved_key)

    clean_manifest = {k: v for k, v in manifest.items() if k not in ("signature", "ed25519_sig")}
    manifest_bytes = canonical_json_bytes(clean_manifest)

    return verify_signature(manifest_bytes, sig_b64, public_key_b64=resolved_key)


def verify_query_fingerprint(
    patch: Dict[str, Any],
    expected_fp: Optional[str] = None,
) -> bool:
    """
    Verify deterministic SHA-256 fingerprint integrity of a patch query.

    1. Validates that the fingerprint is a well-formed 64-character hex digest
       and matches expected_fp (when supplied).
    2. When 'environment' and 'failure' dicts are embedded in the patch,
       recomputes compute_fingerprint(environment, failure) and asserts
       exact cryptographic equality against the claimed fingerprint.
    3. Ensures the payload carries at least one recognized deterministic patch field.
    """
    if not isinstance(patch, dict):
        return False

    raw_fp = patch.get("fingerprint") or ""
    clean_fp = raw_fp.replace("sha256:", "").strip().lower()
    clean_expected = (expected_fp or "").replace("sha256:", "").strip().lower()

    if clean_expected:
        if clean_fp and not hmac.compare_digest(clean_fp, clean_expected):
            return False
        target_fp = clean_expected
    else:
        target_fp = clean_fp

    if len(target_fp) != 64 or not all(c in "0123456789abcdef" for c in target_fp):
        return False

    env = patch.get("environment")
    fail = patch.get("failure")
    if isinstance(env, dict) and isinstance(fail, dict):
        from fmagenticl.client.fingerprint import compute_fingerprint
        recomputed_raw = compute_fingerprint(env, fail, normalize=False).replace("sha256:", "").strip().lower()
        recomputed_norm = compute_fingerprint(env, fail, normalize=True).replace("sha256:", "").strip().lower()
        if not (hmac.compare_digest(recomputed_raw, target_fp) or hmac.compare_digest(recomputed_norm, target_fp)):
            return False

    remediation = patch.get("remediation")
    if not isinstance(remediation, dict):
        remediation = patch.get("resolution_patch")
    if not isinstance(remediation, dict):
        remediation = patch

    valid_fields = (
        "patch_type", "action", "json_patch", "fallback_cli", "file_ops",
        "mcp_uri", "strategy", "config_patch", "unified_diff", "dependency_pin",
        "workaround_advisory", "workaround", "observable", "mitigation_steps"
    )
    if not any(k in remediation for k in valid_fields):
        return False

    return True


# Backward-compatible alias
verify_patch_fingerprint = verify_query_fingerprint


def verify_snapshot_file(
    snapshot_path: str,
    sig_path: Optional[str] = None,
    public_key_b64: Optional[str] = None,
    require_signature: bool = True,
) -> bool:
    """
    Verifies the signature of a snapshot file on disk.

    Args:
        snapshot_path: Path to the snapshot JSON file.
        sig_path: Path to the corresponding .sig file. If omitted,
                  probes {snapshot_path}.sig and {snapshot_stem}.sig.
        public_key_b64: Optional override public key.
        require_signature: If True, missing .sig file returns False with warning.

    Returns:
        True if signature exists and is valid; False otherwise.
    """
    if not os.path.isfile(snapshot_path):
        return False

    resolved_sig_path = sig_path
    if not resolved_sig_path:
        candidate_1 = snapshot_path.rsplit(".json", 1)[0] + ".sig" if snapshot_path.endswith(".json") else snapshot_path + ".sig"
        candidate_2 = snapshot_path + ".sig"
        if os.path.isfile(candidate_1):
            resolved_sig_path = candidate_1
        elif os.path.isfile(candidate_2):
            resolved_sig_path = candidate_2
        else:
            if require_signature:
                print(f"[FMagenticL Verify] Signature file missing for {snapshot_path} (require_signature=True)")
            return False

    if not os.path.isfile(resolved_sig_path):
        if require_signature:
            print(f"[FMagenticL Verify] Signature file missing for {snapshot_path} (require_signature=True)")
        return False

    try:
        with open(snapshot_path, "rb") as f_snap:
            payload_bytes = f_snap.read()
        with open(resolved_sig_path, "r", encoding="utf-8") as f_sig:
            sig_b64 = f_sig.read().strip()
        return verify_signature(payload_bytes, sig_b64, public_key_b64)
    except OSError as e:
        print(f"[FMagenticL Verify] Failed reading snapshot or signature: {e}")
        return False
