"""
Local cache for the FMagenticL client SDK.

Two tiers of storage:
    - In-memory dict, populated from the bundled snapshot at init.
    - On-disk delta cache, populated by edge fetches during runtime.

Lookup order is: memory, then delta cache. Miss falls through to the
middleware's edge-fetch path.

Writes to the delta cache are atomic (temp file + os.replace) with
retry backoff to handle Windows file-lock contention.
"""

import copy
import json
import os
import tempfile
import threading
import time
from typing import Optional, Tuple

from fmagenticl.client.verify import load_keyring, resolve_public_key_for_kid, verify_snapshot_file


class LocalCache:
    def __init__(
        self,
        snapshot_path: str = "snapshot.json",
        delta_path: Optional[str] = None,
        cache_path: Optional[str] = None,
        verify_signature: bool = True,
        sig_path: Optional[str] = None,
        public_key_b64: Optional[str] = None,
        keyring_path: Optional[str] = None,
    ):
        if snapshot_path is None or snapshot_path == "snapshot.json":
            bundled = os.path.join(
                os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                "data",
                "snapshot.json",
            )
            self.snapshot_path = bundled if os.path.exists(bundled) else "snapshot.json"
        else:
            self.snapshot_path = snapshot_path
        self.delta_path = delta_path or cache_path or os.environ.get(
            "FMAGENTICL_DELTA_CACHE_PATH",
            os.path.join(os.path.expanduser("~"), ".fmagenticl", "delta_cache.json"),
        )
        self.verify_signature = (
            verify_signature
            if os.environ.get("FMAGENTICL_VERIFY_SIGNATURES", "1") != "0"
            else False
        )
        self.sig_path = sig_path
        if not self.sig_path and self.snapshot_path:
            cand = self.snapshot_path.rsplit(".json", 1)[0] + ".sig" if self.snapshot_path.endswith(".json") else self.snapshot_path + ".sig"
            if os.path.exists(cand):
                self.sig_path = cand
        self.keyring_path = keyring_path
        self.keyring = load_keyring(keyring_path)
        self.public_key_b64 = public_key_b64
        self._lock = threading.Lock()
        self._memory: dict = {}
        self._signatures_by_id: dict = {}
        self._aliases: dict = {}
        self._delta: dict = {}
        self._snapshot_seq: int = 0
        self._max_seq: int = 0
        self._snapshot_signature_verified: bool = False
        # F2: distinguishes "no snapshot shipped" (harmless, edge-only mode) from
        # "snapshot present but failed verification" (an integrity event to report).
        self._snapshot_verification_failed: bool = False
        self._load_snapshot()
        self._load_delta()

    def _load_snapshot(self) -> None:
        if not self.snapshot_path or not os.path.exists(self.snapshot_path):
            self._snapshot_verification_failed = False
            return

        try:
            with open(self.snapshot_path, "r", encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, ValueError):
            self._snapshot_verification_failed = True
            return

        pub_key = self.public_key_b64
        kid = data.get("kid") if isinstance(data, dict) else None
        if self.keyring and kid and not self.public_key_b64:
            pub_key = resolve_public_key_for_kid(kid, keyring=self.keyring, allow_retired=True)
            if not pub_key:
                self._snapshot_verification_failed = True
                return

        snap_sig_ok = False
        if self.verify_signature:
            if not verify_snapshot_file(
                self.snapshot_path,
                sig_path=self.sig_path,
                public_key_b64=pub_key,
            ):
                # Fail closed: never trust unverified data - but record *why* the cache is
                # empty, so the client can refuse loudly instead of silently going online.
                self._snapshot_verification_failed = True
                return
            snap_sig_ok = True

        try:
            patches = data.get("patches", {}) if isinstance(data, dict) else {}
            sigs_by_id = data.get("signatures_by_id", {}) if isinstance(data, dict) else {}
            raw_aliases = data.get("aliases", {}) if isinstance(data, dict) else {}
            clean_aliases = {
                str(k).replace("sha256:", "").strip().lower(): str(v).replace("sha256:", "").strip().lower()
                for k, v in raw_aliases.items()
            } if isinstance(raw_aliases, dict) else {}
            seq = int(data.get("snapshot_seq", 0)) if isinstance(data, dict) else 0
            if not isinstance(sigs_by_id, dict) or not sigs_by_id:
                sigs_by_id = {}
                if isinstance(patches, dict):
                    for v in patches.values():
                        if isinstance(v, dict) and v.get("id"):
                            sigs_by_id[str(v["id"]).strip().upper()] = v
            with self._lock:
                self._memory = patches
                self._signatures_by_id = {str(k).strip().upper(): v for k, v in sigs_by_id.items()}
                self._aliases = clean_aliases
                self._snapshot_seq = seq
                self._max_seq = max(self._max_seq, seq)
                self._snapshot_signature_verified = snap_sig_ok
        except (OSError, ValueError, TypeError):
            pass

    def _load_delta(self) -> None:
        if not os.path.exists(self.delta_path):
            return
        try:
            with open(self.delta_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            with self._lock:
                self._delta = data if isinstance(data, dict) else {}
                for v in self._delta.values():
                    if isinstance(v, dict):
                        sid = v.get("id") or (v.get("manifest") or {}).get("target_id")
                        if sid:
                            self._signatures_by_id[str(sid).strip().upper()] = v
                        m = v.get("manifest")
                        if isinstance(m, dict) and m.get("snapshot_seq"):
                            try:
                                self._max_seq = max(self._max_seq, int(m["snapshot_seq"]))
                            except (TypeError, ValueError):
                                pass
        except (OSError, ValueError):
            pass

    def _save_delta(self) -> None:
        with self._lock:
            data_copy = copy.deepcopy(self._delta)
        os.makedirs(os.path.dirname(self.delta_path), exist_ok=True)
        for attempt in range(3):
            try:
                fd, tmp_path = tempfile.mkstemp(
                    dir=os.path.dirname(self.delta_path),
                    suffix=".tmp",
                )
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    json.dump(data_copy, f)
                os.replace(tmp_path, self.delta_path)
                return
            except OSError:
                time.sleep(0.05 * (2 ** attempt))

    def resolve_alias(self, fp_hex: str) -> str:
        clean_hex = fp_hex.replace("sha256:", "").strip().lower()
        with self._lock:
            return self._aliases.get(clean_hex, clean_hex)

    def get_with_source(self, fp_hex: str) -> Tuple[Optional[dict], bool, str]:
        """Return (deepcopy(patch), from_memory, canonical_fp_hex)."""
        clean_hex = fp_hex.replace("sha256:", "").strip().lower()
        with self._lock:
            for k in (clean_hex, fp_hex, f"sha256:{clean_hex}"):
                if k in self._memory:
                    return copy.deepcopy(self._memory[k]), True, clean_hex
            alias_target = self._aliases.get(clean_hex)
            if alias_target:
                for k in (alias_target, f"sha256:{alias_target}"):
                    if k in self._memory:
                        return copy.deepcopy(self._memory[k]), True, alias_target
            for k in (clean_hex, fp_hex, f"sha256:{clean_hex}"):
                if k in self._delta:
                    return copy.deepcopy(self._delta[k]), False, clean_hex
        return None, False, clean_hex

    def get(self, fp_hex: str) -> Optional[dict]:
        patch, _, _ = self.get_with_source(fp_hex)
        return patch

    def get_by_id(self, sig_id: str) -> Optional[dict]:
        """O(1) lookup by signature ID (e.g. SIG-2026-0001)."""
        if not sig_id or not isinstance(sig_id, str):
            return None
        key = sig_id.strip().upper()
        with self._lock:
            rec = self._signatures_by_id.get(key)
            return copy.deepcopy(rec) if rec is not None else None

    def put(self, fp_hex: str, patch: dict) -> None:
        clean_hex = fp_hex.replace("sha256:", "").strip().lower()
        remote_seq = 0
        if isinstance(patch, dict) and isinstance(patch.get("manifest"), dict):
            try:
                remote_seq = int(patch["manifest"].get("snapshot_seq", 0) or 0)
            except (TypeError, ValueError):
                remote_seq = 0
            floor_seq = max(self._snapshot_seq, self._max_seq)
            if remote_seq > 0 and floor_seq > 0 and remote_seq < floor_seq:
                raise ValueError(f"Rollback rejected: snapshot_seq {remote_seq} < {floor_seq}")
        with self._lock:
            copied = copy.deepcopy(patch)
            self._delta[clean_hex] = copied
            if isinstance(copied, dict):
                sid = copied.get("id") or (copied.get("manifest") or {}).get("target_id")
                if sid:
                    self._signatures_by_id[str(sid).strip().upper()] = copied
            if remote_seq > self._max_seq:
                self._max_seq = remote_seq
        self._save_delta()

    def list_all(self) -> list:
        with self._lock:
            if self._signatures_by_id:
                return [copy.deepcopy(v) for v in self._signatures_by_id.values()]
            return [copy.deepcopy(v) for v in self._memory.values()]

    def resolve(self, fp_hex: str) -> Optional[dict]:
        """Backward-compatible alias for get()."""
        return self.get(fp_hex)

    def store(self, fp_hex: str, patch: dict) -> None:
        """Backward-compatible alias for put()."""
        self.put(fp_hex, patch)

    def stats(self) -> dict:
        with self._lock:
            return {
                "memory_entries": len(self._memory),
                "delta_entries": len(self._delta),
            }
