"""Reproducible local RecallPacketCache and Rust broker latency benchmark.

Runs against a disposable synthetic SQLite/SQLCipher vault and (when present)
the reviewed local ONNX models (bge-small-en-v1.5-int8 and minilm-l6-range7).
Reports wall-clock latency, cache hit rate, invalidations, and byte-identical
output verification without making billed provider claims.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import statistics
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.memory_host import MemoryHost  # noqa: E402
from scripts.native_mcp import NativeMCP  # noqa: E402


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    index = min(len(ordered) - 1, max(0, int(round((pct / 100.0) * (len(ordered) - 1)))))
    return ordered[index]


def run_benchmark(binary: Path, cache: Path, *, records: int = 40, runs: int = 30) -> dict[str, object]:
    with tempfile.TemporaryDirectory(prefix="memorycore-cache-bench-") as tmp:
        root = Path(tmp).resolve()
        sources = root / "sources"
        sources.mkdir()
        db = root / "bench.sqlite3"
        cfg_path = root / "host.json"
        cfg = {
            "synthetic": True,
            "backend": "native",
            "database": str(db),
            "allow_plaintext": True,
            "read_workers": 2,
            "sessions": [
                {
                    "id": "bench",
                    "scope": "synthetic:cache-bench",
                    "source_root": str(sources),
                    "allow_admin": True,
                    "use_memories": True,
                    "generate_memories": True,
                    "redact_secrets": True,
                    "disable_on_external_context": True,
                }
            ],
        }
        cfg_path.write_text(json.dumps(cfg), encoding="utf-8")
        subprocess.run([str(binary), "--init", "--config", str(cfg_path)], check=True, capture_output=True)

        # Create synthetic source-bound facts.
        for i in range(records):
            note = sources / f"decision-{i:03d}.md"
            text = (
                f"Decision: Release region policy {i:03d}\n"
                f"Synthetic service {i:03d} deploys in ap-southeast-2 with encrypted local storage "
                f"and source-checked recall verification.\n"
            )
            note.write_text(text, encoding="utf-8")

        # Run uncached (packet_cache_entries=0) vs cached (packet_cache_entries=128).
        def measure(packet_cache_entries: int):
            host = MemoryHost(
                binary,
                cfg_path,
                cache,
                resource_policy={"packet_cache_entries": packet_cache_entries, "packet_cache_ttl_seconds": 60.0},
            )
            try:
                mcp = NativeMCP(host, "bench")
                mcp.handle({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}})
                if packet_cache_entries == 0:
                    req_id = 100
                    for i in range(records):
                        rel = f"decision-{i:03d}.md"
                        prop = json.loads(
                            mcp.handle({"jsonrpc": "2.0", "id": req_id, "method": "tools/call",
                                        "params": {"name": "memory", "arguments": {"propose": rel}}})["result"]["content"][0]["text"]
                        )
                        req_id += 1
                        pid = prop["proposals"][0]["id"]
                        rev = json.loads(
                            mcp.handle({"jsonrpc": "2.0", "id": req_id, "method": "tools/call",
                                        "params": {"name": "memory", "arguments": {"review": pid}}})["result"]["content"][0]["text"]
                        )
                        req_id += 1
                        mcp.handle({"jsonrpc": "2.0", "id": req_id, "method": "tools/call",
                                    "params": {"name": "memory", "arguments": {"accept": pid, "review_digest": rev["review_digest"]}}})
                        req_id += 1
                # Wait briefly for background model warm-up and TurboVec indexing when local models are present.
                deadline = time.monotonic() + 30.0
                while time.monotonic() < deadline:
                    if host.embeddings and host.embeddings.model.identity:
                        host.configure_scopes()
                        st = host.broker.admin("bench", "vector-status", {})
                        if st.get("configured") and st.get("pending", 0) == 0:
                            break
                    time.sleep(0.1)

                query = "Which deployment region does synthetic service 005 use?"
                # Warm one call if vectors are configured so model server & index cache are settled.
                mcp.handle(
                    {
                        "jsonrpc": "2.0",
                        "id": 9,
                        "method": "tools/call",
                        "params": {"name": "memory", "arguments": {"recall": query}},
                    }
                )
                if host.packet_cache is not None:
                    host.packet_cache.invalidate("synthetic:cache-bench")
                timings = []
                payloads = []
                for idx in range(runs):
                    t0 = time.perf_counter()
                    reply = mcp.handle(
                        {
                            "jsonrpc": "2.0",
                            "id": idx + 10,
                            "method": "tools/call",
                            "params": {"name": "memory", "arguments": {"recall": query}},
                        }
                    )
                    timings.append((time.perf_counter() - t0) * 1000.0)
                    payloads.append(reply["result"]["content"][0]["text"])
                invalidation_verified = False
                if packet_cache_entries > 0:
                    target_note = sources / "decision-005.md"
                    original = target_note.read_text(encoding="utf-8")
                    try:
                        target_note.write_text(original + "\nModified source.\n", encoding="utf-8")
                        after_edit = mcp.handle(
                            {
                                "jsonrpc": "2.0",
                                "id": 999,
                                "method": "tools/call",
                                "params": {"name": "memory", "arguments": {"recall": query}},
                            }
                        )
                        invalidation_verified = (
                            after_edit["result"]["content"][0]["text"] != payloads[0]
                            and host.packet_cache.snapshot().get("stale_rejections", 0) >= 1
                        )
                    finally:
                        target_note.write_text(original, encoding="utf-8")
                cache_stats = host.packet_cache.snapshot() if host.packet_cache else {}
                vec_status = host.broker.admin("bench", "vector-status", {})
                return timings, payloads, cache_stats, vec_status, invalidation_verified
            finally:
                host.close()

        uncached_ms, uncached_payloads, _, vec_status, _ = measure(0)
        cached_ms, cached_payloads, cache_stats, _, invalidation_verified = measure(128)
        hit_ms = cached_ms[1:] if len(cached_ms) > 1 else cached_ms
        byte_identical = all(p == uncached_payloads[0] for p in cached_payloads)

        return {
            "records": records,
            "runs": runs,
            "vector_configured": bool(vec_status.get("configured")),
            "vector_model": vec_status.get("model"),
            "byte_identical_output": byte_identical,
            "source_edit_invalidation_verified": invalidation_verified,
            "uncached_ms": {
                "median": round(statistics.median(uncached_ms), 2),
                "p95": round(_percentile(uncached_ms, 95), 2),
                "mean": round(statistics.mean(uncached_ms), 2),
            },
            "cached_hits_ms": {
                "runs": len(hit_ms),
                "median": round(statistics.median(hit_ms), 2),
                "p95": round(_percentile(hit_ms, 95), 2),
                "mean": round(statistics.mean(hit_ms), 2),
            },
            "speedup_median": round(statistics.median(uncached_ms) / max(0.01, statistics.median(hit_ms)), 2),
            "packet_cache": cache_stats,
        }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--records", type=int, default=40)
    parser.add_argument("--runs", type=int, default=30)
    args = parser.parse_args()
    print(json.dumps(run_benchmark(args.binary, args.cache, records=args.records, runs=args.runs), indent=2))


if __name__ == "__main__":
    main()
