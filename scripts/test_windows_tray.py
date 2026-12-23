import json
import contextlib
import io
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from scripts import start_windows_tray
from scripts import windows_tray


class WindowsTrayTests(unittest.TestCase):
    def test_duration_is_compact(self):
        self.assertEqual(windows_tray.duration(8), "8s")
        self.assertEqual(windows_tray.duration(65), "1m 5s")
        self.assertEqual(windows_tray.duration(3665), "1h 1m")

    def test_parse_requires_attach_or_launch(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            windows_tray.parse_args([])
        args = windows_tray.parse_args(["--pid", "123"])
        self.assertEqual(args.pid, 123)
        args = windows_tray.parse_args([
            "--icon", "docs/assets/memorycore-ai-icon.ico",
            "--", sys.executable, "-c", "print('ok')",
        ])
        self.assertEqual(args.command[:2], [sys.executable, "-c"])
        self.assertEqual(args.icon, Path("docs/assets/memorycore-ai-icon.ico"))
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            windows_tray.parse_args(["--pid", "123", "--set-min-idle-hours", "48"])
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            windows_tray.parse_args([
                "--pid", "123", "--preferences", "prefs.json", "--set-min-idle-hours", "nan",
            ])
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            windows_tray.parse_args([
                "--pid", "123", "--preferences", "prefs.json", "--set-refresh-seconds", "0",
            ])
        inspected = windows_tray.parse_args(["--status-json", "--no-launch"])
        self.assertTrue(inspected.no_launch)

    def test_default_icon_path_uses_project_asset(self):
        icon = windows_tray.default_icon_path()
        self.assertIsNotNone(icon)
        self.assertEqual(icon.name, "memorycore-ai-icon.ico")
        self.assertTrue(icon.exists())

    def test_metrics_summary_handles_missing_file_and_caches_unchanged(self):
        missing = Path(tempfile.gettempdir()) / "missing-memorycore-ai-metrics.jsonl"
        if missing.exists():
            missing.unlink()
        result = windows_tray.metrics_summary(missing)
        self.assertTrue(result["configured"])
        self.assertFalse(result["exists"])
        self.assertEqual(result["rows"], 0)
        with tempfile.TemporaryDirectory(prefix="memorycore-tray-mcache-") as tmp:
            metrics = Path(tmp) / "metrics.jsonl"
            metrics.write_text(json.dumps({
                "latency_ms": 2, "error": None, "memory_arguments": ["recall"],
                "packet": {}, "retrieval": {}, "resource": {},
            }) + "\n", encoding="utf-8")
            with patch("scripts.monitored_native_mcp.summarise", wraps=lambda p: {"rows": 1, "errors": {}}) as spy:
                first = windows_tray.metrics_summary(metrics)
                second = windows_tray.metrics_summary(metrics)
            self.assertEqual(first["rows"], 1)
            self.assertEqual(second["rows"], 1)
            spy.assert_called_once()

    def test_preferences_validate_round_trip_and_reset(self):
        with tempfile.TemporaryDirectory(prefix="memorycore-tray-pref-") as tmp:
            prefs = Path(tmp) / "preferences.json"
            windows_tray.update_preferences(
                prefs,
                min_idle_seconds=12 * 60 * 60,
                auto_archive_after_seconds=48 * 60 * 60,
                auto_delete_after_days=90,
                read_only_mode=True,
                refresh_seconds=15,
                notifications=True,
                pause_refresh=True,
            )
            loaded = windows_tray.load_preferences(prefs)
            self.assertEqual(loaded["min_idle_seconds"], 12 * 60 * 60)
            self.assertEqual(loaded["auto_archive_after_seconds"], 48 * 60 * 60)
            self.assertEqual(loaded["auto_delete_after_days"], 90)
            self.assertTrue(loaded["read_only_mode"])
            self.assertEqual(loaded["refresh_seconds"], 15)
            self.assertTrue(loaded["notifications"])
            self.assertTrue(loaded["pause_refresh"])
            with self.assertRaises(ValueError):
                windows_tray.update_preferences(prefs, min_idle_seconds=30)
            with self.assertRaises(ValueError):
                windows_tray.update_preferences(prefs, refresh_seconds=999)
            reset = windows_tray.reset_preferences(prefs)
            self.assertEqual(reset, windows_tray.DEFAULT_PREFERENCES)

    def test_database_size_is_payload_free(self):
        with tempfile.TemporaryDirectory(prefix="memorycore-tray-db-") as tmp:
            database = Path(tmp) / "memory.sqlite3"
            database.write_bytes(b"synthetic")
            result = windows_tray.file_size(database)
            self.assertTrue(result["exists"])
            self.assertEqual(result["bytes"], len(b"synthetic"))

    def test_usage_summary_reports_verified_token_savings_and_handles_nulls(self):
        with tempfile.TemporaryDirectory(prefix="memorycore-tray-usage-") as tmp:
            report = Path(tmp) / "usage.json"
            report.write_text(json.dumps({
                "comparable": True,
                "model_profile": {"model": "synthetic-model", "reasoning_effort": "medium"},
                "quality_regressions": 0,
                "baseline": {"observed_tokens": {"total": 1100, "cached_input": 200}},
                "repaired": {"observed_tokens": {"total": 700, "cached_input": 200,
                                                 "cache_write_input": 0, "reasoning": 40}},
                "total_token_saving": 1 - 700 / 1100,
                "uncached_input_saving": 0.5,
                "cost_saving": None,
            }), encoding="utf-8")
            result = windows_tray.usage_summary(report)
            self.assertTrue(result["configured"])
            self.assertEqual(result["tokens_used"]["total"], 700)
            self.assertEqual(result["tokens_used"]["reasoning"], 40)
            self.assertAlmostEqual(result["total_token_saving"], 1 - 700 / 1100)

            null_report = Path(tmp) / "null-usage.json"
            null_report.write_text(json.dumps({
                "baseline": None,
                "repaired": None,
                "codex_tokens": None,
                "context_budget_sentinel": None,
                "memory_operations": None,
                "model_cost_projection": None,
            }), encoding="utf-8")
            null_result = windows_tray.usage_summary(null_report)
            self.assertIsNone(null_result["tokens_used"])
            self.assertIsNone(null_result["baseline_tokens"])
            self.assertIsNone(null_result["memorycore_packet_cache"])

    def test_best_projected_cost_saving_prefers_matching_model_profile(self):
        projection = {"rows": [
            {"model": "other-model", "reasoning_effort": "low", "estimated_cost_saving_percent": 95.0},
            {"model": "target-model", "reasoning_effort": "medium", "estimated_cost_saving_percent": 42.5},
            {"model": "target-model", "reasoning_effort": "high", "estimated_cost_saving_percent": 77.0},
        ]}
        best = windows_tray.best_projected_cost_saving(
            projection, model_profile={"model": "target-model", "reasoning_effort": "medium"}
        )
        self.assertEqual(best["estimated_cost_saving_percent"], 42.5)

    def test_open_path_rejects_executable_extensions(self):
        with tempfile.TemporaryDirectory(prefix="memorycore-tray-ext-") as tmp:
            bad = Path(tmp) / "payload.exe"
            bad.write_bytes(b"synthetic")
            with self.assertRaisesRegex(ValueError, "unsupported file type"):
                windows_tray.open_path(bad)

    def test_status_labels_and_enforcement_scope(self):
        with tempfile.TemporaryDirectory(prefix="memorycore-tray-labels-") as tmp:
            database = Path(tmp) / "memory.sqlite3"
            database.write_bytes(b"synthetic")
            usage = Path(tmp) / "usage.json"
            usage.write_text(json.dumps({
                "comparable": True,
                "repaired": {"observed_tokens": {"total": 700}},
                "total_token_saving": 0.25,
                "codex_tokens": {"latest_request": {
                    "input_tokens": 1000,
                    "cached_input_tokens": 800,
                    "cache_write_input_tokens": 50,
                    "uncached_input_tokens": 200,
                    "cached_input_percent": 80.0,
                    "uncached_input_percent": 20.0,
                    "output_tokens": 40,
                    "reasoning_output_tokens": 10,
                    "total_tokens": 1040,
                }},
                "context_budget_sentinel": {
                    "estimated_fresh_task_input_saving_percent": 90.0,
                    "estimated_memorycore_packet_tokens": 100,
                },
                "memory_operations": {"packet_cache_effect": {
                    "cacheable_recalls": 10,
                    "hits": 9,
                    "misses": 1,
                    "hit_rate_percent": 90.0,
                    "estimated_full_retrievals_avoided": 9,
                }},
                "model_cost_projection": {"rows": [
                    {"model": "low", "estimated_cost_saving_percent": 70.0},
                    {"model": "high", "estimated_cost_saving_percent": 88.0},
                ]},
            }), encoding="utf-8")
            prefs = Path(tmp) / "preferences.json"
            windows_tray.save_preferences(prefs, {
                **windows_tray.DEFAULT_PREFERENCES,
                "min_idle_seconds": 6 * 60 * 60,
                "auto_archive_after_seconds": 48 * 60 * 60,
                "auto_delete_after_days": 30,
                "refresh_seconds": 10,
                "notifications": True,
            })
            process = windows_tray.MemoryCoreProcess(pid=123)
            process.started_at = windows_tray.now()
            snapshot = windows_tray.status_snapshot(
                process,
                database=database,
                preferences=prefs,
                usage_report=usage,
                profile_name="synthetic-demo",
            )
            labels = snapshot["labels"]
            self.assertEqual(labels["profile_name"], "synthetic-demo")
            self.assertEqual(labels["idle_generation_hours"], 6)
            self.assertEqual(labels["auto_archive_hours"], 48)
            self.assertEqual(labels["auto_delete_days"], 30)
            self.assertEqual(labels["refresh_seconds"], 10)
            self.assertTrue(labels["notifications"])
            self.assertIn("refresh_seconds", snapshot["enforcement_scope"]["live_in_tray"])
            self.assertIn("read_only_mode", snapshot["enforcement_scope"]["advisory_only"])
            self.assertEqual(labels["database"], "present")
            self.assertEqual(labels["token_saving_percent"], 25)
            self.assertEqual(labels["provider_cached_input_percent"], 80.0)
            self.assertEqual(labels["provider_cache_write_input_tokens"], 50)
            self.assertEqual(labels["memorycore_packet_cache_hit_rate_percent"], 90.0)
            self.assertEqual(labels["memorycore_full_retrievals_avoided"], 9)
            self.assertEqual(labels["estimated_fresh_task_input_saving_percent"], 90.0)
            self.assertEqual(labels["best_projected_cost_saving_percent"], 88.0)
            self.assertIn("[synthetic-demo]", windows_tray.tooltip(snapshot))

    def test_status_cache_summary_can_use_metrics_packet_cache(self):
        with tempfile.TemporaryDirectory(prefix="memorycore-tray-cache-") as tmp:
            metrics = Path(tmp) / "metrics.jsonl"
            metrics.write_text(json.dumps({
                "latency_ms": 1,
                "error": None,
                "memory_arguments": ["recall"],
                "packet": {},
                "retrieval": {"packet_cache": "hit"},
                "packet_cache": {"hits": 7, "misses": 3},
                "resource": {},
            }) + "\n", encoding="utf-8")
            process = windows_tray.MemoryCoreProcess(pid=123)
            process.started_at = windows_tray.now()
            snapshot = windows_tray.status_snapshot(process, metrics=metrics)
            labels = snapshot["labels"]
            self.assertEqual(labels["memorycore_packet_cache_hit_rate_percent"], 70.0)
            self.assertEqual(labels["memorycore_packet_cache_hits"], 7)
            self.assertEqual(labels["memorycore_packet_cache_misses"], 3)

    def test_status_json_and_diagnostics_bundle_with_new_flags(self):
        with tempfile.TemporaryDirectory(prefix="memorycore-tray-test-") as tmp:
            status = Path(tmp) / "status.json"
            diag = Path(tmp) / "diag.json"
            prefs = Path(tmp) / "preferences.json"
            with contextlib.redirect_stdout(io.StringIO()):
                windows_tray.main([
                    "--status-json",
                    "--no-launch",
                    "--profile-name", "lab",
                    "--cwd", tmp,
                    "--database", str(Path(tmp) / "missing.sqlite3"),
                    "--preferences", str(prefs),
                    "--usage-report", str(Path(tmp) / "missing-usage.json"),
                    "--set-min-idle-hours", "6",
                    "--set-auto-delete-days", "30",
                    "--set-read-only",
                    "--set-refresh-seconds", "10",
                    "--set-notifications", "on",
                    "--set-pause-refresh", "on",
                    "--status-file", str(status),
                    "--export-diagnostics", str(diag),
                ])
            data = json.loads(status.read_text(encoding="utf-8"))
            self.assertEqual(data["name"], "MemoryCore AI")
            self.assertEqual(data["profile_name"], "lab")
            self.assertEqual(data["preferences"]["min_idle_seconds"], 6 * 60 * 60)
            self.assertEqual(data["preferences"]["auto_delete_after_days"], 30)
            self.assertTrue(data["preferences"]["read_only_mode"])
            self.assertEqual(data["preferences"]["refresh_seconds"], 10)
            self.assertTrue(data["preferences"]["notifications"])
            self.assertTrue(data["preferences"]["pause_refresh"])
            diag_data = json.loads(diag.read_text(encoding="utf-8"))
            self.assertTrue(diag_data["payload_free"])
            self.assertEqual(diag_data["schema"], "memorycore-ai-tray-diagnostics/v1")

    def test_status_json_launches_and_writes_snapshot(self):
        with tempfile.TemporaryDirectory(prefix="memorycore-tray-launch-") as tmp:
            status = Path(tmp) / "status.json"
            with contextlib.redirect_stdout(io.StringIO()):
                windows_tray.main([
                    "--status-json",
                    "--cwd", tmp,
                    "--database", str(Path(tmp) / "missing.sqlite3"),
                    "--preferences", str(Path(tmp) / "preferences.json"),
                    "--usage-report", str(Path(tmp) / "missing-usage.json"),
                    "--set-min-idle-hours", "6",
                    "--set-auto-delete-days", "30",
                    "--status-file", str(status),
                    "--", sys.executable, "-c", "import time; time.sleep(0.2)",
                ])
            data = json.loads(status.read_text(encoding="utf-8"))
            self.assertEqual(data["name"], "MemoryCore AI")
            self.assertEqual(data["mode"], "launched")
            self.assertIn("metrics", data)
            self.assertFalse(data["database"]["exists"])
            self.assertFalse(data["usage"]["exists"])

    def test_standard_launcher_builds_local_tray_command(self):
        with tempfile.TemporaryDirectory(prefix="memorycore-tray-launcher-") as tmp:
            home = (Path(tmp) / "memorycore-ai-local").resolve()
            host = home / "host.json"
            database = home / "vault" / "custom.sqlite3"
            host.parent.mkdir(parents=True)
            host.write_text(json.dumps({"database": str(database)}), encoding="utf-8")
            args = start_windows_tray.parse_args([
                "--home", str(home),
                "--python", sys.executable,
                "--profile-name", "work",
                "--refresh-seconds", "15",
                "--notifications", "on",
                "--read-only",
                "--status-json",
            ])
            generated = start_windows_tray.tray_argv(args)
            self.assertIn("--status-json", generated)
            self.assertIn(str(database), generated)
            self.assertIn("--config", generated)
            self.assertIn("--docs-dir", generated)
            self.assertIn("work", generated)
            self.assertIn("--set-refresh-seconds", generated)
            self.assertIn("--set-notifications", generated)
            self.assertIn("--set-read-only", generated)
            self.assertIn("scripts.monitored_native_mcp", generated)
            self.assertIn(str(home / "tray-preferences.json"), generated)

    def test_launcher_and_tray_report_malformed_and_duplicate_config_cleanly(self):
        with tempfile.TemporaryDirectory(prefix="memorycore-tray-corrupt-") as tmp:
            home = Path(tmp)
            (home / "host.json").write_text("{corrupt", encoding="utf-8")
            with self.assertRaises(ValueError):
                start_windows_tray.host_database(home / "host.json")
            (home / "host.json").write_text('{"database":"a","database":"b"}', encoding="utf-8")
            with self.assertRaises(ValueError):
                start_windows_tray.host_database(home / "host.json")
            (home / "host.json").write_text('{"database":123}', encoding="utf-8")
            with self.assertRaises(ValueError):
                start_windows_tray.host_database(home / "host.json")
            prefs = home / "prefs.json"
            prefs.write_text("{corrupt", encoding="utf-8")
            with self.assertRaises(ValueError):
                windows_tray.load_preferences(prefs)

    def test_provider_prompt_cache_preserves_zero_percent(self):
        summary = windows_tray.provider_prompt_cache_summary({
            "input_tokens": None,
            "cached_input_tokens": None,
            "cached_input_percent": 0.0,
            "uncached_input_percent": 100.0,
        })
        self.assertEqual(summary["cached_input_percent"], 0.0)
        self.assertEqual(summary["uncached_input_percent"], 100.0)

    def test_tray_caches_and_destroys_icon_handle_once_and_posts_wm_null(self):
        if windows_tray.os.name != "nt":
            self.skipTest("Windows tray icon lifecycle test requires Windows")
        with tempfile.TemporaryDirectory(prefix="memorycore-tray-icon-") as tmp:
            icon_file = Path(tmp) / "icon.ico"
            icon_file.write_bytes(b"synthetic")
            proc = windows_tray.MemoryCoreProcess(pid=windows_tray.os.getpid())
            app = windows_tray.TrayApp(proc, icon=icon_file, project_dir=tmp)
            app.hwnd = 42
            fake_user32 = MagicMock()
            fake_user32.LoadImageW.return_value = 999
            fake_user32.CreatePopupMenu.return_value = 111
            fake_shell32 = MagicMock()
            fake_shell32.Shell_NotifyIconW.return_value = 1
            with patch.object(windows_tray.ctypes.windll, "user32", fake_user32), \
                 patch.object(windows_tray.ctypes.windll, "shell32", fake_shell32):
                app._add_icon()
                app._update_icon()
                app._update_icon()
                app._show_menu()
                app._cleanup()
            fake_user32.LoadImageW.assert_called_once()
            fake_user32.DestroyIcon.assert_called_once_with(999)
            fake_user32.PostMessageW.assert_called_with(42, windows_tray.WM_NULL, 0, 0)


if __name__ == "__main__":
    unittest.main()
