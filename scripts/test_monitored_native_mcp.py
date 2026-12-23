import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

from scripts.monitored_native_mcp import MetricsLog, MonitoredNativeMCP, summarise


class MonitoredNativeMCPTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.metrics = Path(self.tmp.name) / "metrics.jsonl"
        self.host = Mock(sessions={"fixed": {}})
        self.server = MonitoredNativeMCP(self.host, "fixed", MetricsLog(self.metrics))

    def initialize(self):
        return self.server.handle({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                                   "params": {"protocolVersion": "2025-06-18"}})

    def test_metrics_are_payload_free_but_keep_recall_health(self):
        self.initialize()
        packet = {"mode": "verified_hybrid",
                  "packet": "Memory data; {\"scope\":\"local\"}\n{\"summary\":\"Synthetic Adelaide payload\"}\nomitted=0; candidates_capped=false",
                  "tokens": 11}
        def exchange(request):
            return {"id": request["id"], "session": "fixed", "semantic_host": {
                "resource_limited": False,
                "resource_budget": {"pressured": False, "memory_pressure": False,
                                    "system_cpu_pressure": False, "host_cpu_pressure": False,
                                    "inference_limit": 4},
                "retrieval": {"vector_state": "ready", "reranker_state": "ready",
                              "reranker_scored": 1, "reranker_candidates": 1},
                "timing": {"encode_ms": 1.0, "candidates_ms": 2.0, "rerank_ms": 3.0,
                           "final_ms": 4.0},
                "index_errors": 0,
                "index": {"stored": 1, "failed": 0, "deferred": 0},
            }, "result": {"result": {"content": [{"type": "text", "text": json.dumps(packet)}]}}}
        self.host.exchange.side_effect = exchange
        response = self.server.handle({"jsonrpc": "2.0", "id": "call", "method": "tools/call",
                                       "params": {"name": "memory",
                                                  "arguments": {"recall": "private query text"}}})
        self.assertIn("result", response)
        row = json.loads(self.metrics.read_text(encoding="utf-8"))
        self.assertEqual(row["memory_arguments"], ["recall"])
        self.assertEqual(row["packet"]["mode"], "verified_hybrid")
        self.assertEqual(row["packet"]["included"], 1)
        self.assertEqual(row["packet"]["omitted"], 0)
        self.assertEqual(row["retrieval"]["vector_state"], "ready")
        self.assertNotIn("private query text", json.dumps(row))
        self.assertNotIn("Synthetic Adelaide payload", json.dumps(row))

    def test_summary_counts_errors_and_states(self):
        rows = [
            {"latency_ms": 10, "tool_text_tokens": 50, "response_tokens": 70,
             "error": None, "memory_arguments": ["recall"], "packet": {"mode": "verified_hybrid"},
             "retrieval": {"vector_state": "ready", "reranker_state": "ready"}, "resource": {}},
            {"latency_ms": 30, "error": "queue_full", "memory_arguments": ["recall"],
             "packet": {}, "retrieval": {"vector_state": "unavailable"},
             "resource": {"system_cpu_pressure": True}},
            {"latency_ms": 1, "error": None, "memory_arguments": ["recall"], "packet": {},
             "retrieval": {"packet_cache": "hit"}, "packet_cache": {"hits": 7, "misses": 2},
             "resource": {}},
            {"latency_ms": 1, "error": None, "memory_arguments": ["propose"], "packet": {},
             "retrieval": {}, "packet_cache": {"hits": None, "misses": None}, "resource": {}},
        ]
        self.metrics.write_text("\n".join(json.dumps(row) for row in rows), encoding="utf-8")
        result = summarise(self.metrics)
        self.assertEqual(result["rows"], 4)
        self.assertEqual(result["errors"], {"queue_full": 1})
        self.assertEqual(result["vector_states"], {"ready": 1, "unavailable": 1})
        self.assertEqual(result["packet_cache_states"], {"hit": 1})
        self.assertEqual(result["packet_cache_latest"], {"hits": 7, "misses": 2})
        self.assertEqual(result["packet_cache_effect"]["hit_rate_percent"], 77.78)
        self.assertEqual(result["packet_cache_effect"]["estimated_full_retrievals_avoided"], 7)
        self.assertEqual(result["resource_pressure_events"], {"system_cpu_pressure": 1})
        self.assertEqual(result["included_memories"]["count"], 0)
        self.assertEqual(result["malformed_lines"], 0)

    def test_mismatched_response_id_is_rejected_and_logged(self):
        self.initialize()
        self.host.exchange.return_value = {
            "id": "wrong-id",
            "session": "fixed",
            "result": {"result": {"content": [{"type": "text", "text": "{}"}]}},
        }
        response = self.server.handle({
            "jsonrpc": "2.0",
            "id": "call-mismatch",
            "method": "tools/call",
            "params": {"name": "memory", "arguments": {"recall": "synthetic query"}},
        })
        self.assertIn("error", response)
        row = json.loads(self.metrics.read_text(encoding="utf-8"))
        self.assertEqual(row["error"], "native_response_rejected")
        self.assertNotIn("synthetic query", json.dumps(row))

    def test_memory_arguments_log_review_forget_review_and_code_context(self):
        self.initialize()
        for key, value in (("review_forget", "abc"), ("review", "def"), ("code_context", "fn")):
            self.host.exchange.side_effect = lambda req: {
                "id": req["id"],
                "session": "fixed",
                "result": {"result": {"content": [{"type": "text", "text": "{}"}]}},
            }
            resp = self.server.handle({
                "jsonrpc": "2.0",
                "id": f"call-{key}",
                "method": "tools/call",
                "params": {"name": "memory", "arguments": {key: value}},
            })
            self.assertIn("result", resp)
        logged = [json.loads(line)["memory_arguments"] for line in self.metrics.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(logged, [["review_forget"], ["review"], ["code_context"]])

    def test_summary_skips_malformed_jsonl_lines(self):
        self.metrics.write_text(
            json.dumps({"latency_ms": 5, "error": None, "memory_arguments": ["recall"], "packet": {}, "retrieval": {}, "resource": {}})
            + "\n{truncated json line\n[]\n",
            encoding="utf-8",
        )
        result = summarise(self.metrics)
        self.assertEqual(result["rows"], 1)
        self.assertEqual(result["malformed_lines"], 2)

    def test_summary_accumulates_cache_counters_across_restarts_and_sanitises_errors(self):
        rows = [
            {"latency_ms": 1, "error": "Sensitive user query echoed", "memory_arguments": ["recall"],
             "packet": {}, "retrieval": {"packet_cache": "hit"}, "packet_cache": {"hits": 7, "misses": 3}, "resource": {}},
            {"latency_ms": 2, "error": {"code": -32602, "message": "secret text"}, "memory_arguments": ["recall"],
             "packet": {}, "retrieval": {"packet_cache": "miss"}, "packet_cache": {"hits": 2, "misses": 1}, "resource": {}},
            {"latency_ms": 3, "error": None, "memory_arguments": ["recall"],
             "packet": {}, "retrieval": {"packet_cache": "hit"}, "packet_cache": {"hits": 4, "misses": 1}, "resource": {}},
        ]
        self.metrics.write_text("\n".join(json.dumps(r) for r in rows), encoding="utf-8")
        result = summarise(self.metrics)
        self.assertEqual(result["errors"], {"error_redacted": 1, "rpc_-32602": 1})
        self.assertEqual(result["packet_cache_effect"]["hits"], 11)
        self.assertEqual(result["packet_cache_effect"]["misses"], 4)
        self.assertEqual(result["packet_cache_effect"]["cacheable_recalls"], 15)
        self.assertNotIn("Sensitive user query", json.dumps(result))
        self.assertNotIn("secret text", json.dumps(result))


if __name__ == "__main__":
    unittest.main()
