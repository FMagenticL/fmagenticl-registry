"""Comprehensive regression & hardening tests for FMagenticL v3.1."""

import json
import shutil
import subprocess
import urllib.error
from email.message import Message
from pathlib import Path
from unittest.mock import MagicMock

from fmagenticl.client.local_cache import LocalCache
from fmagenticl.client.middleware import FMagenticLClient
from fmagenticl.client.scanner import WorkspaceScanner
from fmagenticl.client import verify as verify_mod
from scripts.registry_lint_gate import validate_signature_record
from scripts.scout_threat_intel import fetch_json, scout_nvd

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_scanner_matches_github_workflow_glob_and_prunes_git_objects(tmp_path):
    ws = tmp_path / "repo"
    (ws / ".github" / "workflows").mkdir(parents=True)
    (ws / ".github" / "workflows" / "ci.yml").write_text(
        "jobs:\n  test:\n    steps:\n      - uses: anthropics/claude-code-action@v1\n",
        encoding="utf-8",
    )
    (ws / ".git" / "objects" / "ab").mkdir(parents=True)
    (ws / ".git" / "objects" / "ab" / "AGENTS.md").write_text("Ignored\u200b\n", encoding="utf-8")

    snap = REPO_ROOT / "fmagenticl" / "data" / "snapshot.json"
    # Load all 82 signatures from signatures/ so SIG-2026-0071 is present
    sigs = {}
    patches = {}
    for sf in sorted((REPO_ROOT / "signatures").glob("SIG-2026-*.json")):
        rec = json.loads(sf.read_text(encoding="utf-8"))
        sigs[rec["id"]] = rec
        patches[rec["fingerprint"].replace("sha256:", "")] = rec
    tmp_snap = tmp_path / "snapshot.json"
    tmp_snap.write_text(json.dumps({"snapshot_seq": 3005, "signatures_by_id": sigs, "patches": patches, "aliases": {}}), encoding="utf-8")
    cache = LocalCache(snapshot_path=str(tmp_snap), delta_path=str(tmp_path / "delta.json"), verify_signature=False)
    client = FMagenticLClient(local_cache=cache, require_signature=False, air_gap=True)

    report = WorkspaceScanner(client).scan_workspace(ws)
    found_ids = {f["signature_id"] for f in report["findings"]}
    assert "SIG-2026-0071" in found_ids
    assert not any(".git/objects" in f["file_path"] for f in report["findings"])


def test_local_cache_get_by_id_and_put_indexing(tmp_path):
    snap = REPO_ROOT / "fmagenticl" / "data" / "snapshot.json"
    cache = LocalCache(snapshot_path=str(snap), delta_path=str(tmp_path / "delta.json"), verify_signature=True)
    rec = cache.get_by_id("sig-2026-0001")
    assert rec is not None and rec["id"] == "SIG-2026-0001"

    new_rec = {"id": "SIG-2026-9001", "manifest": {"snapshot_seq": 9999}}
    cache.put("a" * 64, new_rec)
    assert cache.get_by_id("SIG-2026-9001")["id"] == "SIG-2026-9001"


def test_lookup_signature_edge_fallback_and_invalid_sig_metric(tmp_path, monkeypatch):
    cache = LocalCache(snapshot_path=str(tmp_path / "missing.json"), delta_path=str(tmp_path / "delta.json"), verify_signature=False)
    client = FMagenticLClient(local_cache=cache, require_signature=True, air_gap=False)

    bad_resp = MagicMock()
    bad_resp.status_code = 200
    bad_resp.json.return_value = {"id": "SIG-2026-9999"}  # unsigned -> should increment signature_invalid without KeyError
    monkeypatch.setattr("fmagenticl.client.middleware.httpx.get", lambda *a, **kw: bad_resp)

    assert client.lookup_signature("SIG-2026-9999") is None
    assert client._metrics["signature_invalid"] >= 1


def test_verify_ed25519_key_cache_reuses_decoded_key(monkeypatch):
    verify_mod._decode_ed25519_public_key.cache_clear()
    calls = 0
    orig_from_pub = verify_mod.Ed25519PublicKey.from_public_bytes

    def counting_from_pub(b):
        nonlocal calls
        calls += 1
        return orig_from_pub(b)

    monkeypatch.setattr(verify_mod.Ed25519PublicKey, "from_public_bytes", staticmethod(counting_from_pub))
    for _ in range(5):
        verify_mod.verify_signature(b"hello", "invalid_sig")
    assert calls == 1


def test_scout_fetch_json_retries_429_and_scout_nvd(monkeypatch):
    attempts = 0

    class FakeResp:
        def __init__(self, body: bytes):
            self._body = body

        def read(self, n=-1):
            return self._body

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def fake_urlopen(req, timeout=20):
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            hdrs = Message()
            hdrs["Retry-After"] = "0"
            raise urllib.error.HTTPError(req.full_url, 429, "Too Many Requests", hdrs, None)
        return FakeResp(json.dumps({
            "vulnerabilities": [{
                "cve": {
                    "id": "CVE-2026-77777",
                    "metrics": {"cvssMetricV31": [{"cvssData": {"baseSeverity": "CRITICAL"}}]},
                }
            }]
        }).encode("utf-8"))

    monkeypatch.setattr("scripts.scout_threat_intel.urllib.request.urlopen", fake_urlopen)
    monkeypatch.setattr("scripts.scout_threat_intel.time.sleep", lambda *_: None)

    cands, next_num = scout_nvd(set(), 83)
    assert attempts >= 2
    assert len(cands) >= 1
    assert next_num > 83
    assert validate_signature_record(cands[0], cands[0]["id"]) == []


def test_mcp_js_rejects_batch_array_and_missing_snapshot():
    node = shutil.which("node")
    if not node:
        return
    mcp_path = (REPO_ROOT / "functions" / "mcp.js").as_posix()
    script = f"""
    import {{ onRequestPost }} from "file://{mcp_path}";
    const batchRes = await onRequestPost({{
      request: new Request("https://example.com/mcp", {{ method: "POST", body: JSON.stringify([{{ jsonrpc: "2.0", id: 1, method: "ping" }}]) }}),
      env: {{}}
    }});
    const batchJson = await batchRes.json();
    const noSnapRes = await onRequestPost({{
      request: new Request("https://example.com/mcp", {{ method: "POST", body: JSON.stringify({{ jsonrpc: "2.0", id: 2, method: "tools/call", params: {{ name: "fmagenticl_lookup_signature", arguments: {{ query: "SIG-2026-0001" }} }} }}) }}),
      env: {{}}
    }});
    const noSnapJson = await noSnapRes.json();
    console.log(JSON.stringify({{ batchCode: batchJson.error.code, noSnapCode: noSnapJson.error.code }}));
    """
    proc = subprocess.run([node, "--input-type=module", "-e", script], capture_output=True, text=True, check=True)
    res = json.loads(proc.stdout)
    assert res["batchCode"] == -32600
    assert res["noSnapCode"] == -32603
