"""Windows system tray companion for a local MemoryCore AI process.

The tray process can either launch MemoryCore AI from a command after ``--`` or
attach to an existing PID. It keeps no memory payloads and only reports local
process state plus optional payload-free metrics summaries.
"""
import argparse
import ctypes
from ctypes import wintypes
import json
import math
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time


APP_NAME = "MemoryCore AI"
ROOT = Path(__file__).resolve().parents[1]
DEFAULT_ICON = ROOT / "docs" / "assets" / "memorycore-ai-icon.ico"
PREFERENCES_SCHEMA = "memorycore-ai-tray-preferences/v1"
DEFAULT_PREFERENCES = {
    "schema": PREFERENCES_SCHEMA,
    "min_idle_seconds": 24 * 60 * 60,
    "auto_archive_after_seconds": None,
    "auto_delete_after_days": 365,
    "read_only_mode": False,
    "refresh_seconds": 3,
    "notifications": False,
    "pause_refresh": False,
}
ALLOWED_OPEN_EXTENSIONS = frozenset({
    ".json", ".jsonl", ".md", ".txt", ".html", ".svg", ".csv", ".toml",
})
ADVISORY_PREFERENCE_KEYS = (
    "min_idle_seconds",
    "auto_archive_after_seconds",
    "auto_delete_after_days",
    "read_only_mode",
)
LIVE_PREFERENCE_KEYS = ("refresh_seconds", "notifications", "pause_refresh")

WM_NULL = 0x0000
WM_USER = 0x0400
WM_TRAYICON = WM_USER + 20
WM_DESTROY = 0x0002
WM_COMMAND = 0x0111
WM_TIMER = 0x0113
WM_RBUTTONUP = 0x0205
WM_LBUTTONDBLCLK = 0x0203
NIM_ADD = 0x00000000
NIM_MODIFY = 0x00000001
NIM_DELETE = 0x00000002
NIF_MESSAGE = 0x00000001
NIF_ICON = 0x00000002
NIF_TIP = 0x00000004
NIF_INFO = 0x00000010
NIIF_INFO = 0x00000001
NIIF_WARNING = 0x00000002
IDI_APPLICATION = 32512
IMAGE_ICON = 1
LR_LOADFROMFILE = 0x00000010
TPM_RIGHTBUTTON = 0x0002
MF_STRING = 0x00000000
MF_GRAYED = 0x00000001
MF_CHECKED = 0x00000008
MF_POPUP = 0x00000010
MF_SEPARATOR = 0x00000800

CMD_STATUS = 1001
CMD_METRICS = 1002
CMD_FOLDER = 1003
CMD_RESTART = 1004
CMD_EXIT = 1005
CMD_PREFERENCES = 1006
CMD_USAGE = 1007
CMD_VAULT = 1008
CMD_DIAGNOSTICS = 1009
CMD_PROFILE_CHECK = 1010
CMD_CONFIG = 1011
CMD_DOCS = 1012
CMD_TOGGLE_READ_ONLY = 1020
CMD_TOGGLE_PAUSE_REFRESH = 1021
CMD_TOGGLE_NOTIFICATIONS = 1022
CMD_IDLE_12H = 1030
CMD_IDLE_24H = 1031
CMD_IDLE_48H = 1032
CMD_IDLE_7D = 1033
CMD_RETENTION_90D = 1040
CMD_RETENTION_180D = 1041
CMD_RETENTION_365D = 1042
CMD_RETENTION_730D = 1043
CMD_REFRESH_3S = 1050
CMD_REFRESH_10S = 1051
CMD_REFRESH_30S = 1052
CMD_REFRESH_60S = 1053
CMD_RESET_PREFS = 1060

IDLE_PRESETS = (
    (CMD_IDLE_12H, "12 hours", 12 * 3600),
    (CMD_IDLE_24H, "24 hours (default)", 24 * 3600),
    (CMD_IDLE_48H, "48 hours", 48 * 3600),
    (CMD_IDLE_7D, "7 days", 7 * 24 * 3600),
)
RETENTION_PRESETS = (
    (CMD_RETENTION_90D, "90 days", 90),
    (CMD_RETENTION_180D, "180 days", 180),
    (CMD_RETENTION_365D, "365 days (default)", 365),
    (CMD_RETENTION_730D, "730 days", 730),
)
REFRESH_PRESETS = (
    (CMD_REFRESH_3S, "3 seconds (default)", 3),
    (CMD_REFRESH_10S, "10 seconds", 10),
    (CMD_REFRESH_30S, "30 seconds", 30),
    (CMD_REFRESH_60S, "60 seconds", 60),
)


def now():
    return time.time()


def duration(seconds):
    seconds = max(0, int(seconds))
    hours, remainder = divmod(seconds, 3600)
    minutes, seconds = divmod(remainder, 60)
    if hours:
        return f"{hours}h {minutes}m"
    if minutes:
        return f"{minutes}m {seconds}s"
    return f"{seconds}s"


def file_size(path):
    if path is None:
        return {"configured": False}
    path = Path(path)
    if not path.exists():
        return {"configured": True, "path": str(path), "exists": False, "bytes": 0}
    return {"configured": True, "path": str(path), "exists": True, "bytes": path.stat().st_size}


def default_icon_path():
    return DEFAULT_ICON if DEFAULT_ICON.exists() else None


def resolve_icon_path(path):
    if path is not None:
        return Path(path)
    return default_icon_path()


def _parse_bool_flag(value):
    text = str(value).strip().lower()
    if text in {"1", "true", "yes", "on"}:
        return True
    if text in {"0", "false", "no", "off"}:
        return False
    raise argparse.ArgumentTypeError("expected on/off or true/false")


def validate_preferences(preferences):
    if preferences.get("schema") != PREFERENCES_SCHEMA:
        raise ValueError("Unsupported tray preferences schema")
    idle = preferences.get("min_idle_seconds")
    archive = preferences.get("auto_archive_after_seconds")
    delete = preferences.get("auto_delete_after_days")
    refresh = preferences.get("refresh_seconds")
    if type(idle) is not int or not 3600 <= idle <= 365 * 24 * 60 * 60:
        raise ValueError("Idle generation interval must be between one hour and 365 days")
    if archive is not None and (type(archive) is not int or not 3600 <= archive <= 365 * 24 * 60 * 60):
        raise ValueError("Auto-archive interval must be null or between one hour and 365 days")
    if delete is not None and (type(delete) is not int or not 1 <= delete <= 36500):
        raise ValueError("Auto-delete days must be null or between 1 and 36500")
    if type(preferences.get("read_only_mode")) is not bool:
        raise ValueError("Read-only mode must be boolean")
    if type(refresh) is not int or not 1 <= refresh <= 300:
        raise ValueError("Refresh interval must be between 1 and 300 seconds")
    if type(preferences.get("notifications")) is not bool:
        raise ValueError("Notifications setting must be boolean")
    if type(preferences.get("pause_refresh")) is not bool:
        raise ValueError("Pause refresh setting must be boolean")


def _write_json_atomic(path, payload):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(payload, indent=2, sort_keys=True)
    fd, tmp_name = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(text)
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return path


def load_preferences(path):
    if path is None:
        return dict(DEFAULT_PREFERENCES)
    path = Path(path)
    if not path.exists():
        return dict(DEFAULT_PREFERENCES)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"Malformed tray preferences file {path}: {exc}") from None
    if not isinstance(data, dict):
        raise ValueError("Unsupported tray preferences file")
    preferences = dict(DEFAULT_PREFERENCES)
    preferences.update(data)
    validate_preferences(preferences)
    return preferences


def save_preferences(path, preferences):
    path = Path(path)
    validate_preferences(preferences)
    return _write_json_atomic(path, preferences)


def update_preferences(path, **changes):
    preferences = load_preferences(path)
    preferences.update({key: value for key, value in changes.items() if value is not None})
    save_preferences(path, preferences)
    return preferences


def reset_preferences(path):
    preferences = dict(DEFAULT_PREFERENCES)
    save_preferences(path, preferences)
    return preferences


class MemoryCoreProcess:
    def __init__(self, command=None, pid=None, cwd=None):
        if bool(command) == bool(pid):
            raise ValueError("Provide either a launch command or an existing PID")
        self.command = list(command or [])
        self.pid = pid
        self.cwd = Path(cwd).resolve() if cwd else None
        self.process = None
        self.started_at = None

    def start(self):
        if self.pid:
            self.started_at = now()
            return
        creationflags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
        self.process = subprocess.Popen(
            self.command,
            cwd=str(self.cwd) if self.cwd else None,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=creationflags,
        )
        self.pid = self.process.pid
        self.started_at = now()

    def running(self):
        if self.process is not None:
            return self.process.poll() is None
        if self.pid is None:
            return False
        if os.name != "nt":
            try:
                os.kill(int(self.pid), 0)
            except ProcessLookupError:
                return False
            except PermissionError:
                return True
            except OSError:
                return False
            return True
        _configure_win32_apis()
        handle = ctypes.windll.kernel32.OpenProcess(0x1000, False, int(self.pid))
        if not handle:
            return False
        try:
            code = wintypes.DWORD()
            if not ctypes.windll.kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
                return False
            return code.value == 259
        finally:
            ctypes.windll.kernel32.CloseHandle(handle)

    def stop(self):
        if self.process is not None and self.running():
            self.process.terminate()
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=5)

    def restart(self):
        if not self.command:
            raise ValueError("Cannot restart when attached to an existing PID")
        self.stop()
        self.pid = None
        self.process = None
        self.start()

    def status(self):
        running = self.running()
        return {
            "name": APP_NAME,
            "pid": self.pid,
            "running": running,
            "uptime_seconds": int(now() - self.started_at) if running and self.started_at else 0,
            "mode": "attached" if self.command == [] else "launched",
        }


_METRICS_CACHE_LOCK = threading.Lock()
_METRICS_CACHE = {}


def metrics_summary(path, *, use_cache=True):
    if path is None:
        return {"configured": False}
    path = Path(path)
    if not path.exists():
        return {"configured": True, "path": str(path), "exists": False, "rows": 0}
    stat = path.stat()
    cache_key = str(path.resolve())
    stamp = (stat.st_size, stat.st_mtime_ns)
    if use_cache:
        with _METRICS_CACHE_LOCK:
            cached = _METRICS_CACHE.get(cache_key)
            if cached is not None and cached[0] == stamp:
                return dict(cached[1])
    try:
        from scripts.monitored_native_mcp import summarise
    except ModuleNotFoundError:
        if __package__ in {None, ""}:
            sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
            from scripts.monitored_native_mcp import summarise
        else:
            raise
    summary = summarise(path)
    result = {"configured": True, "path": str(path), "exists": True, **summary}
    if use_cache:
        with _METRICS_CACHE_LOCK:
            _METRICS_CACHE[cache_key] = (stamp, dict(result))
    return result


def usage_summary(path):
    if path is None:
        return {"configured": False}
    path = Path(path)
    if not path.exists():
        return {"configured": True, "path": str(path), "exists": False}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"Malformed usage report {path}: {exc}") from None
    if not isinstance(data, dict):
        raise ValueError("Unsupported usage report")
    baseline_block = data.get("baseline")
    repaired_block = data.get("repaired")
    codex_tokens = data.get("codex_tokens")
    sentinel = data.get("context_budget_sentinel")
    memory_operations = data.get("memory_operations")
    projection = data.get("model_cost_projection")
    model_profile = data.get("model_profile")
    baseline = baseline_block.get("observed_tokens") if isinstance(baseline_block, dict) else None
    repaired = repaired_block.get("observed_tokens") if isinstance(repaired_block, dict) else None
    codex_latest = codex_tokens.get("latest_request") if isinstance(codex_tokens, dict) else None
    return {
        "configured": True,
        "path": str(path),
        "exists": True,
        "comparable": data.get("comparable"),
        "model_profile": model_profile if isinstance(model_profile, dict) else None,
        "quality_regressions": data.get("quality_regressions"),
        "tokens_used": repaired if isinstance(repaired, dict) else None,
        "baseline_tokens": baseline if isinstance(baseline, dict) else None,
        "total_token_saving": data.get("total_token_saving"),
        "uncached_input_saving": data.get("uncached_input_saving"),
        "cost_saving": data.get("cost_saving"),
        "codex_tokens": codex_tokens if isinstance(codex_tokens, dict) else None,
        "provider_prompt_cache": provider_prompt_cache_summary(codex_latest, repaired),
        "context_reduction": {
            "estimated_memorycore_packet_tokens": sentinel.get("estimated_memorycore_packet_tokens"),
            "estimated_fresh_task_input_saving_percent": sentinel.get("estimated_fresh_task_input_saving_percent"),
            "topic_drift": sentinel.get("topic_drift"),
            "recommendation": sentinel.get("recommendation"),
        } if isinstance(sentinel, dict) else None,
        "memorycore_packet_cache": memory_operations.get("packet_cache_effect") if isinstance(memory_operations, dict) else None,
        "best_projected_cost_saving": best_projected_cost_saving(projection, model_profile=model_profile),
    }


def provider_prompt_cache_summary(codex_latest, repaired_tokens=None):
    source = codex_latest if isinstance(codex_latest, dict) and codex_latest else {}
    if not source and isinstance(repaired_tokens, dict):
        source = {
            "input_tokens": repaired_tokens.get("input"),
            "cached_input_tokens": repaired_tokens.get("cached_input"),
            "cache_write_input_tokens": repaired_tokens.get("cache_write_input"),
            "uncached_input_tokens": repaired_tokens.get("uncached_input"),
            "output_tokens": repaired_tokens.get("output"),
            "reasoning_output_tokens": repaired_tokens.get("reasoning"),
            "total_tokens": repaired_tokens.get("total"),
        }
    if not source:
        return None
    input_tokens = source.get("input_tokens")
    cached = source.get("cached_input_tokens")
    uncached = source.get("uncached_input_tokens")
    if uncached is None and isinstance(input_tokens, int) and not isinstance(input_tokens, bool) \
            and isinstance(cached, int) and not isinstance(cached, bool):
        uncached = input_tokens - cached
    cached_pct = source.get("cached_input_percent")
    uncached_pct = source.get("uncached_input_percent")
    return {
        "input_tokens": input_tokens,
        "cached_input_tokens": cached,
        "cache_write_input_tokens": source.get("cache_write_input_tokens"),
        "uncached_input_tokens": uncached,
        "cached_input_percent": cached_pct if cached_pct is not None else percent(cached, input_tokens),
        "uncached_input_percent": uncached_pct if uncached_pct is not None else percent(uncached, input_tokens),
        "output_tokens": source.get("output_tokens"),
        "reasoning_output_tokens": source.get("reasoning_output_tokens"),
        "total_tokens": source.get("total_tokens"),
    }


def percent(part, whole):
    if isinstance(part, bool) or isinstance(whole, bool):
        return None
    if not isinstance(part, (int, float)) or not isinstance(whole, (int, float)) or whole <= 0:
        return None
    return round((part / whole) * 100, 2)


def best_projected_cost_saving(projection, *, model_profile=None):
    if not isinstance(projection, dict):
        return None
    rows = projection.get("rows", [])
    if not isinstance(rows, list):
        return None
    candidates = [
        row for row in rows
        if isinstance(row, dict)
        and isinstance(row.get("estimated_cost_saving_percent"), (int, float))
        and not isinstance(row.get("estimated_cost_saving_percent"), bool)
    ]
    if not candidates:
        return None
    if isinstance(model_profile, dict) and model_profile.get("model"):
        target_model = str(model_profile["model"]).lower()
        target_effort = str(model_profile.get("reasoning_effort", "")).lower()
        exact = [
            row for row in candidates
            if str(row.get("model", "")).lower() == target_model
            and (not target_effort or str(row.get("reasoning_effort", "")).lower() == target_effort)
        ]
        if exact:
            return max(exact, key=lambda row: row["estimated_cost_saving_percent"])
        same_model = [row for row in candidates if str(row.get("model", "")).lower() == target_model]
        if same_model:
            return max(same_model, key=lambda row: row["estimated_cost_saving_percent"])
    return max(candidates, key=lambda row: row["estimated_cost_saving_percent"])


def packet_cache_summary(metrics, usage):
    usage_cache = usage.get("memorycore_packet_cache") if isinstance(usage, dict) else None
    if isinstance(usage_cache, dict):
        return usage_cache
    metrics_cache = metrics.get("packet_cache_effect") if isinstance(metrics, dict) else None
    if isinstance(metrics_cache, dict):
        return metrics_cache
    return None


def cache_summary(metrics, usage):
    provider = usage.get("provider_prompt_cache") if isinstance(usage, dict) else None
    packet = packet_cache_summary(metrics, usage)
    context = usage.get("context_reduction") if isinstance(usage, dict) else None
    projected = usage.get("best_projected_cost_saving") if isinstance(usage, dict) else None
    configured = any(isinstance(value, dict) for value in (provider, packet, context, projected))
    return {
        "configured": configured,
        "provider_prompt_cache": provider if isinstance(provider, dict) else None,
        "memorycore_packet_cache": packet if isinstance(packet, dict) else None,
        "context_reduction": context if isinstance(context, dict) else None,
        "best_projected_cost_saving": projected if isinstance(projected, dict) else None,
    }


def status_labels(snapshot):
    preferences = snapshot.get("preferences", {})
    database = snapshot.get("database", {})
    usage = snapshot.get("usage", {})
    cache = snapshot.get("cache", {})
    provider_cache = (cache.get("provider_prompt_cache") or {}) if isinstance(cache, dict) else {}
    packet_cache = (cache.get("memorycore_packet_cache") or {}) if isinstance(cache, dict) else {}
    context_reduction = (cache.get("context_reduction") or {}) if isinstance(cache, dict) else {}
    projected = (cache.get("best_projected_cost_saving") or {}) if isinstance(cache, dict) else {}
    labels = {
        "health": "running" if snapshot.get("running") else "stopped",
        "mode": snapshot.get("mode"),
        "profile_name": snapshot.get("profile_name"),
        "pid": snapshot.get("pid"),
        "uptime": snapshot.get("uptime"),
        "database": "not configured",
        "read_only": bool(preferences.get("read_only_mode")),
        "refresh_seconds": preferences.get("refresh_seconds", DEFAULT_PREFERENCES["refresh_seconds"]),
        "notifications": bool(preferences.get("notifications")),
        "pause_refresh": bool(preferences.get("pause_refresh")),
        "idle_generation_hours": None,
        "auto_archive_hours": None,
        "auto_delete_days": preferences.get("auto_delete_after_days"),
        "token_saving_percent": None,
        "provider_cached_input_percent": provider_cache.get("cached_input_percent"),
        "provider_uncached_input_percent": provider_cache.get("uncached_input_percent"),
        "provider_cache_write_input_tokens": provider_cache.get("cache_write_input_tokens"),
        "memorycore_packet_cache_hit_rate_percent": packet_cache.get("hit_rate_percent"),
        "memorycore_packet_cache_hits": packet_cache.get("hits"),
        "memorycore_packet_cache_misses": packet_cache.get("misses"),
        "memorycore_full_retrievals_avoided": packet_cache.get("estimated_full_retrievals_avoided"),
        "estimated_fresh_task_input_saving_percent": context_reduction.get("estimated_fresh_task_input_saving_percent"),
        "best_projected_cost_saving_percent": projected.get("estimated_cost_saving_percent"),
    }
    if database.get("configured"):
        labels["database"] = "present" if database.get("exists") else "missing"
        labels["database_bytes"] = database.get("bytes", 0)
    idle = preferences.get("min_idle_seconds")
    if isinstance(idle, int) and not isinstance(idle, bool):
        labels["idle_generation_hours"] = round(idle / 3600, 2)
    archive = preferences.get("auto_archive_after_seconds")
    if isinstance(archive, int) and not isinstance(archive, bool):
        labels["auto_archive_hours"] = round(archive / 3600, 2)
    saving = usage.get("total_token_saving")
    if isinstance(saving, (int, float)) and not isinstance(saving, bool):
        labels["token_saving_percent"] = round(saving * 100, 2)
    return labels


def status_snapshot(
    process,
    metrics=None,
    *,
    database=None,
    preferences=None,
    usage_report=None,
    profile_name=None,
    last_error=None,
    profile_check=None,
):
    snapshot = process.status()
    snapshot["uptime"] = duration(snapshot["uptime_seconds"])
    snapshot["profile_name"] = profile_name
    metrics_data = metrics_summary(metrics)
    usage_data = usage_summary(usage_report)
    snapshot["metrics"] = metrics_data
    snapshot["database"] = file_size(database)
    snapshot["preferences"] = load_preferences(preferences)
    snapshot["enforcement_scope"] = {
        "live_in_tray": list(LIVE_PREFERENCE_KEYS),
        "advisory_only": list(ADVISORY_PREFERENCE_KEYS),
    }
    snapshot["usage"] = usage_data
    snapshot["cache"] = cache_summary(metrics_data, usage_data)
    snapshot["last_error"] = last_error
    snapshot["profile_check"] = profile_check
    snapshot["labels"] = status_labels(snapshot)
    return snapshot


def run_profile_check(config_path, *, server_name="memorycore_ai_monitored", codex_config=None):
    if not config_path:
        return {"ok": False, "read_only": True, "issues": ["No --config path supplied to the tray."]}
    config_path = Path(config_path).resolve()
    home = config_path.parent
    cfg = Path(codex_config).resolve() if codex_config else (Path.home() / ".codex" / "config.toml")
    try:
        from scripts.setup_local_rollout import diagnose_profile
    except ModuleNotFoundError:
        if __package__ in {None, ""}:
            sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
            from scripts.setup_local_rollout import diagnose_profile
        else:
            raise
    return diagnose_profile(home, cfg, server_name)


def export_diagnostics(destination, snapshot):
    """Write a single payload-free diagnostic JSON bundle atomically."""
    bundle = {
        "schema": "memorycore-ai-tray-diagnostics/v1",
        "exported_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "payload_free": True,
        "status": snapshot,
    }
    return _write_json_atomic(destination, bundle)


def tooltip(snapshot):
    if not isinstance(snapshot, dict):
        return "MemoryCore AI status unavailable"
    state = "running" if snapshot.get("running") else "stopped"
    profile = f" [{snapshot['profile_name']}]" if snapshot.get("profile_name") else ""
    flags = []
    prefs = snapshot.get("preferences") or {}
    if prefs.get("read_only_mode"):
        flags.append("RO")
    if prefs.get("pause_refresh"):
        flags.append("paused")
    flag_text = f" ({','.join(flags)})" if flags else ""
    return (
        f"MemoryCore AI{profile} {state}{flag_text}; "
        f"PID {snapshot.get('pid') or 'n/a'}; uptime {snapshot.get('uptime', '0s')}"
    )


def write_status_file(path, snapshot):
    if path is None:
        return None
    return _write_json_atomic(path, snapshot)


def open_path(path):
    if path is None:
        return
    target = Path(path)
    if not target.is_dir() and target.suffix.lower() not in ALLOWED_OPEN_EXTENSIONS:
        raise ValueError(f"Refusing to open unsupported file type: {target.suffix or '(none)'}")
    if os.name == "nt":
        os.startfile(str(target))
        return
    raise RuntimeError("Opening files from the tray is only supported on Windows")


_WIN32_APIS_CONFIGURED = False


def _configure_win32_apis():
    global _WIN32_APIS_CONFIGURED
    if os.name != "nt" or _WIN32_APIS_CONFIGURED:
        return
    kernel32 = ctypes.windll.kernel32
    user32 = ctypes.windll.user32
    shell32 = ctypes.windll.shell32

    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    kernel32.GetExitCodeProcess.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    kernel32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
    kernel32.GetModuleHandleW.restype = HINSTANCE

    user32.RegisterClassW.argtypes = [ctypes.POINTER(WNDCLASS)]
    user32.RegisterClassW.restype = wintypes.ATOM
    user32.UnregisterClassW.argtypes = [wintypes.LPCWSTR, HINSTANCE]
    user32.UnregisterClassW.restype = wintypes.BOOL
    user32.CreateWindowExW.argtypes = [
        wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD,
        ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
        wintypes.HWND, wintypes.HMENU, HINSTANCE, wintypes.LPVOID,
    ]
    user32.CreateWindowExW.restype = wintypes.HWND
    user32.DestroyWindow.argtypes = [wintypes.HWND]
    user32.DestroyWindow.restype = wintypes.BOOL
    user32.DefWindowProcW.argtypes = [wintypes.HWND, wintypes.UINT, WPARAM, LPARAM]
    user32.DefWindowProcW.restype = LRESULT
    user32.LoadImageW.argtypes = [
        HINSTANCE, wintypes.LPCWSTR, wintypes.UINT, ctypes.c_int, ctypes.c_int, wintypes.UINT,
    ]
    user32.LoadImageW.restype = wintypes.HANDLE
    user32.LoadIconW.argtypes = [HINSTANCE, ctypes.c_void_p]
    user32.LoadIconW.restype = HICON
    user32.DestroyIcon.argtypes = [HICON]
    user32.DestroyIcon.restype = wintypes.BOOL
    user32.SetTimer.argtypes = [wintypes.HWND, ctypes.c_size_t, wintypes.UINT, ctypes.c_void_p]
    user32.SetTimer.restype = ctypes.c_size_t
    user32.KillTimer.argtypes = [wintypes.HWND, ctypes.c_size_t]
    user32.KillTimer.restype = wintypes.BOOL
    user32.GetMessageW.argtypes = [ctypes.POINTER(wintypes.MSG), wintypes.HWND, wintypes.UINT, wintypes.UINT]
    user32.GetMessageW.restype = wintypes.BOOL
    user32.TranslateMessage.argtypes = [ctypes.POINTER(wintypes.MSG)]
    user32.TranslateMessage.restype = wintypes.BOOL
    user32.DispatchMessageW.argtypes = [ctypes.POINTER(wintypes.MSG)]
    user32.DispatchMessageW.restype = LRESULT
    user32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, WPARAM, LPARAM]
    user32.PostMessageW.restype = wintypes.BOOL
    user32.PostQuitMessage.argtypes = [ctypes.c_int]
    user32.PostQuitMessage.restype = None
    user32.CreatePopupMenu.argtypes = []
    user32.CreatePopupMenu.restype = wintypes.HMENU
    user32.AppendMenuW.argtypes = [wintypes.HMENU, wintypes.UINT, ctypes.c_size_t, wintypes.LPCWSTR]
    user32.AppendMenuW.restype = wintypes.BOOL
    user32.GetCursorPos.argtypes = [ctypes.POINTER(wintypes.POINT)]
    user32.GetCursorPos.restype = wintypes.BOOL
    user32.SetForegroundWindow.argtypes = [wintypes.HWND]
    user32.SetForegroundWindow.restype = wintypes.BOOL
    user32.TrackPopupMenu.argtypes = [
        wintypes.HMENU, wintypes.UINT, ctypes.c_int, ctypes.c_int,
        ctypes.c_int, wintypes.HWND, ctypes.c_void_p,
    ]
    user32.TrackPopupMenu.restype = wintypes.BOOL
    user32.DestroyMenu.argtypes = [wintypes.HMENU]
    user32.DestroyMenu.restype = wintypes.BOOL

    shell32.Shell_NotifyIconW.argtypes = [wintypes.DWORD, ctypes.POINTER(NOTIFYICONDATA)]
    shell32.Shell_NotifyIconW.restype = wintypes.BOOL
    _WIN32_APIS_CONFIGURED = True


if os.name == "nt":
    WPARAM = ctypes.c_size_t
    LPARAM = ctypes.c_ssize_t
    LRESULT = ctypes.c_ssize_t
    HICON = wintypes.HANDLE
    HCURSOR = wintypes.HANDLE
    HBRUSH = wintypes.HANDLE
    HINSTANCE = wintypes.HANDLE

    class NOTIFYICONDATA(ctypes.Structure):
        _fields_ = [
            ("cbSize", wintypes.DWORD),
            ("hWnd", wintypes.HWND),
            ("uID", wintypes.UINT),
            ("uFlags", wintypes.UINT),
            ("uCallbackMessage", wintypes.UINT),
            ("hIcon", HICON),
            ("szTip", wintypes.WCHAR * 128),
            ("dwState", wintypes.DWORD),
            ("dwStateMask", wintypes.DWORD),
            ("szInfo", wintypes.WCHAR * 256),
            ("uTimeoutOrVersion", wintypes.UINT),
            ("szInfoTitle", wintypes.WCHAR * 64),
            ("dwInfoFlags", wintypes.DWORD),
        ]

    WNDPROCTYPE = ctypes.WINFUNCTYPE(LRESULT, wintypes.HWND, wintypes.UINT, WPARAM, LPARAM)

    class WNDCLASS(ctypes.Structure):
        _fields_ = [
            ("style", wintypes.UINT),
            ("lpfnWndProc", WNDPROCTYPE),
            ("cbClsExtra", ctypes.c_int),
            ("cbWndExtra", ctypes.c_int),
            ("hInstance", HINSTANCE),
            ("hIcon", HICON),
            ("hCursor", HCURSOR),
            ("hbrBackground", HBRUSH),
            ("lpszMenuName", wintypes.LPCWSTR),
            ("lpszClassName", wintypes.LPCWSTR),
        ]


class TrayApp:
    def __init__(
        self,
        process,
        *,
        metrics=None,
        status_file=None,
        project_dir=None,
        keep_after_exit=False,
        database=None,
        preferences=None,
        usage_report=None,
        icon=None,
        vault_dir=None,
        config=None,
        docs_dir=None,
        profile_name=None,
        codex_config=None,
        server_name="memorycore_ai_monitored",
    ):
        if os.name != "nt":
            raise RuntimeError("The MemoryCore AI tray companion requires Windows")
        self.process = process
        self.metrics = Path(metrics) if metrics else None
        self.database = Path(database) if database else None
        self.preferences = Path(preferences) if preferences else None
        self.usage_report = Path(usage_report) if usage_report else None
        self.config = Path(config).resolve() if config else None
        self.codex_config = Path(codex_config).resolve() if codex_config else None
        self.server_name = server_name
        self.docs_dir = Path(docs_dir).resolve() if docs_dir else None
        self.profile_name = profile_name
        self.icon = resolve_icon_path(icon)
        self.status_file = Path(status_file) if status_file else (Path(project_dir or Path.cwd()) / "outputs" / "memorycore-ai-tray-status.json")
        self.project_dir = Path(project_dir).resolve() if project_dir else Path.cwd()
        self.vault_dir = Path(vault_dir).resolve() if vault_dir else None
        self.keep_after_exit = keep_after_exit
        self.class_name = "MemoryCoreAITrayWindow"
        self.hwnd = None
        self.menu = None
        self._hinst = None
        self._class_registered = False
        self._hicon = None
        self._owns_icon = False
        self._icon_added = False
        self._last_snapshot = None
        self._last_running = None
        self._last_error = None
        self._last_profile_check = None
        self._prefs_lock = threading.Lock()
        self._refresh_busy = False
        self._refresh_stop = threading.Event()
        self._refresh_thread = None
        self._timer_ms = 3000
        self._proc = WNDPROCTYPE(self._wndproc)

    def _current_preferences(self):
        try:
            return load_preferences(self.preferences)
        except (OSError, ValueError):
            return dict(DEFAULT_PREFERENCES)

    def _apply_timer(self, refresh_seconds):
        ms = max(1000, min(300_000, int(refresh_seconds) * 1000))
        if self.hwnd and ms != self._timer_ms:
            ctypes.windll.user32.KillTimer(self.hwnd, 1)
            ctypes.windll.user32.SetTimer(self.hwnd, 1, ms, None)
        self._timer_ms = ms

    def _show_balloon(self, title, body, *, warning=False):
        if not self.hwnd or not self._icon_added:
            return
        data = self._notify_data(tooltip(self._last_snapshot))
        data.uFlags |= NIF_INFO
        data.szInfoTitle = str(title)[:63]
        data.szInfo = str(body)[:255]
        data.dwInfoFlags = NIIF_WARNING if warning else NIIF_INFO
        ctypes.windll.shell32.Shell_NotifyIconW(NIM_MODIFY, ctypes.byref(data))

    def _record_error(self, context, exc):
        self._last_error = {"context": context, "type": type(exc).__name__}
        if self._current_preferences().get("notifications"):
            self._show_balloon("MemoryCore AI tray error", f"{context}: {type(exc).__name__}", warning=True)

    def _collect_snapshot(self):
        return status_snapshot(
            self.process,
            self.metrics,
            database=self.database,
            preferences=self.preferences,
            usage_report=self.usage_report,
            profile_name=self.profile_name,
            last_error=self._last_error,
            profile_check=self._last_profile_check,
        )

    def run(self):
        _configure_win32_apis()
        self.process.start()
        try:
            self._create_window()
            self._load_icon()
            self._add_icon()
            self._timer_ms = max(1000, int(self._current_preferences().get("refresh_seconds", 3)) * 1000)
            ctypes.windll.user32.SetTimer(self.hwnd, 1, self._timer_ms, None)
            msg = wintypes.MSG()
            while ctypes.windll.user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
                ctypes.windll.user32.TranslateMessage(ctypes.byref(msg))
                ctypes.windll.user32.DispatchMessageW(ctypes.byref(msg))
        finally:
            self._refresh_stop.set()
            if self._refresh_thread and self._refresh_thread.is_alive():
                self._refresh_thread.join(timeout=2)
            self._cleanup()
            self.process.stop()

    def _load_icon(self):
        if self._hicon:
            return self._hicon
        icon = None
        owns = False
        if self.icon and self.icon.exists():
            icon = ctypes.windll.user32.LoadImageW(
                None,
                str(self.icon),
                IMAGE_ICON,
                0,
                0,
                LR_LOADFROMFILE,
            )
            owns = bool(icon)
        if not icon:
            icon = ctypes.windll.user32.LoadIconW(None, ctypes.c_void_p(IDI_APPLICATION))
            owns = False
        self._hicon = icon
        self._owns_icon = owns
        return self._hicon

    def _destroy_icon(self):
        if self._hicon and self._owns_icon:
            ctypes.windll.user32.DestroyIcon(self._hicon)
        self._hicon = None
        self._owns_icon = False

    def _cleanup(self):
        if self.hwnd:
            ctypes.windll.user32.KillTimer(self.hwnd, 1)
        self._remove_icon()
        self._destroy_icon()
        if self.hwnd:
            ctypes.windll.user32.DestroyWindow(self.hwnd)
            self.hwnd = None
        if self._class_registered and self._hinst is not None:
            ctypes.windll.user32.UnregisterClassW(self.class_name, self._hinst)
            self._class_registered = False

    def _create_window(self):
        hinst = ctypes.windll.kernel32.GetModuleHandleW(None)
        self._hinst = hinst
        cls = WNDCLASS()
        cls.lpfnWndProc = self._proc
        cls.hInstance = hinst
        cls.lpszClassName = self.class_name
        if not ctypes.windll.user32.RegisterClassW(ctypes.byref(cls)):
            raise ctypes.WinError()
        self._class_registered = True
        self.hwnd = ctypes.windll.user32.CreateWindowExW(
            0, self.class_name, APP_NAME, 0, 0, 0, 0, 0, None, None, hinst, None
        )
        if not self.hwnd:
            raise ctypes.WinError()

    def _notify_data(self, tip):
        data = NOTIFYICONDATA()
        data.cbSize = ctypes.sizeof(NOTIFYICONDATA)
        data.hWnd = self.hwnd
        data.uID = 1
        data.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP
        data.uCallbackMessage = WM_TRAYICON
        data.hIcon = self._load_icon()
        data.szTip = tip[:127]
        return data

    def _add_icon(self):
        snapshot = self._collect_snapshot()
        self._last_snapshot = snapshot
        self._last_running = snapshot.get("running")
        data = self._notify_data(tooltip(snapshot))
        if not ctypes.windll.shell32.Shell_NotifyIconW(NIM_ADD, ctypes.byref(data)):
            raise ctypes.WinError()
        self._icon_added = True

    def _apply_snapshot_to_icon(self, snapshot):
        prev_running = self._last_running
        self._last_snapshot = snapshot
        self._last_running = snapshot.get("running")
        prefs = snapshot.get("preferences") or {}
        self._apply_timer(prefs.get("refresh_seconds", 3))
        data = self._notify_data(tooltip(snapshot))
        ctypes.windll.shell32.Shell_NotifyIconW(NIM_MODIFY, ctypes.byref(data))
        if prev_running is True and snapshot.get("running") is False and prefs.get("notifications"):
            self._show_balloon("MemoryCore AI stopped", f"PID {snapshot.get('pid') or 'n/a'} exited.", warning=True)
        if not snapshot.get("running") and not self.keep_after_exit:
            ctypes.windll.user32.PostQuitMessage(0)

    def _update_icon(self):
        prefs = self._current_preferences()
        if prefs.get("pause_refresh"):
            return
        try:
            snapshot = self._collect_snapshot()
            write_status_file(self.status_file, snapshot)
        except (OSError, ValueError) as exc:
            self._last_error = {"context": "refresh", "type": type(exc).__name__}
            running = self.process.running()
            snapshot = {
                "running": running,
                "pid": self.process.pid,
                "profile_name": self.profile_name,
                "preferences": prefs,
                "uptime": duration(int(now() - self.process.started_at) if running and self.process.started_at else 0),
                "last_error": self._last_error,
            }
        self._apply_snapshot_to_icon(snapshot)

    def _schedule_background_refresh(self):
        if self._refresh_busy or self._refresh_stop.is_set():
            return
        if self._current_preferences().get("pause_refresh"):
            return
        self._refresh_busy = True

        def worker():
            try:
                self._update_icon()
            finally:
                self._refresh_busy = False

        self._refresh_thread = threading.Thread(target=worker, daemon=True)
        self._refresh_thread.start()

    def _remove_icon(self):
        if self.hwnd and self._icon_added:
            data = NOTIFYICONDATA()
            data.cbSize = ctypes.sizeof(NOTIFYICONDATA)
            data.hWnd = self.hwnd
            data.uID = 1
            ctypes.windll.shell32.Shell_NotifyIconW(NIM_DELETE, ctypes.byref(data))
            self._icon_added = False

    def _build_options_menu(self, prefs):
        user32 = ctypes.windll.user32
        options = user32.CreatePopupMenu()
        ro_flags = MF_STRING | (MF_CHECKED if prefs.get("read_only_mode") else 0)
        pause_flags = MF_STRING | (MF_CHECKED if prefs.get("pause_refresh") else 0)
        notify_flags = MF_STRING | (MF_CHECKED if prefs.get("notifications") else 0)
        user32.AppendMenuW(options, ro_flags, CMD_TOGGLE_READ_ONLY, "Read-only mode (advisory)")
        user32.AppendMenuW(options, pause_flags, CMD_TOGGLE_PAUSE_REFRESH, "Pause background refresh")
        user32.AppendMenuW(options, notify_flags, CMD_TOGGLE_NOTIFICATIONS, "Transition notifications")
        user32.AppendMenuW(options, MF_SEPARATOR, 0, None)

        idle_menu = user32.CreatePopupMenu()
        for cmd_id, label, seconds in IDLE_PRESETS:
            flags = MF_STRING | (MF_CHECKED if prefs.get("min_idle_seconds") == seconds else 0)
            user32.AppendMenuW(idle_menu, flags, cmd_id, label)
        user32.AppendMenuW(options, MF_POPUP, idle_menu, "Idle generation delay (advisory)")

        retention_menu = user32.CreatePopupMenu()
        for cmd_id, label, days in RETENTION_PRESETS:
            flags = MF_STRING | (MF_CHECKED if prefs.get("auto_delete_after_days") == days else 0)
            user32.AppendMenuW(retention_menu, flags, cmd_id, label)
        user32.AppendMenuW(options, MF_POPUP, retention_menu, "Archive retention (advisory)")

        refresh_menu = user32.CreatePopupMenu()
        for cmd_id, label, seconds in REFRESH_PRESETS:
            flags = MF_STRING | (MF_CHECKED if prefs.get("refresh_seconds", 3) == seconds else 0)
            user32.AppendMenuW(refresh_menu, flags, cmd_id, label)
        user32.AppendMenuW(options, MF_POPUP, refresh_menu, "Refresh interval")

        user32.AppendMenuW(options, MF_SEPARATOR, 0, None)
        user32.AppendMenuW(options, MF_STRING, CMD_RESET_PREFS, "Reset preferences to defaults")
        return options

    def _show_menu(self):
        user32 = ctypes.windll.user32
        prefs = self._current_preferences()
        snap = self._last_snapshot or {}
        header = tooltip(snap) if snap else f"MemoryCore AI ({self.profile_name or 'default'})"
        self.menu = user32.CreatePopupMenu()
        user32.AppendMenuW(self.menu, MF_STRING | MF_GRAYED, 0, header)
        user32.AppendMenuW(self.menu, MF_SEPARATOR, 0, None)
        user32.AppendMenuW(self.menu, MF_STRING, CMD_STATUS, "Write status snapshot")
        user32.AppendMenuW(self.menu, MF_STRING, CMD_DIAGNOSTICS, "Export payload-free diagnostics")
        if self.config:
            user32.AppendMenuW(self.menu, MF_STRING, CMD_PROFILE_CHECK, "Check profile health")
        user32.AppendMenuW(self.menu, MF_STRING, CMD_METRICS, "Open metrics summary")
        user32.AppendMenuW(self.menu, MF_STRING, CMD_USAGE, "Open usage report")
        user32.AppendMenuW(self.menu, MF_STRING, CMD_PREFERENCES, "Open tray preferences")
        if self.config:
            user32.AppendMenuW(self.menu, MF_STRING, CMD_CONFIG, "Open host config")
        user32.AppendMenuW(self.menu, MF_SEPARATOR, 0, None)
        user32.AppendMenuW(self.menu, MF_POPUP, self._build_options_menu(prefs), "Options")
        user32.AppendMenuW(self.menu, MF_SEPARATOR, 0, None)
        user32.AppendMenuW(self.menu, MF_STRING, CMD_FOLDER, "Open project folder")
        if self.vault_dir:
            user32.AppendMenuW(self.menu, MF_STRING, CMD_VAULT, "Open vault folder")
        if self.docs_dir:
            user32.AppendMenuW(self.menu, MF_STRING, CMD_DOCS, "Open docs folder")
        user32.AppendMenuW(self.menu, MF_SEPARATOR, 0, None)
        if self.process.command:
            user32.AppendMenuW(self.menu, MF_STRING, CMD_RESTART, "Restart MemoryCore AI")
        user32.AppendMenuW(self.menu, MF_STRING, CMD_EXIT, "Exit")
        point = wintypes.POINT()
        user32.GetCursorPos(ctypes.byref(point))
        user32.SetForegroundWindow(self.hwnd)
        user32.TrackPopupMenu(self.menu, TPM_RIGHTBUTTON, point.x, point.y, 0, self.hwnd, None)
        user32.PostMessageW(self.hwnd, WM_NULL, 0, 0)
        user32.DestroyMenu(self.menu)

    def _open_metrics_summary(self):
        if self.metrics is None:
            return
        snapshot = metrics_summary(self.metrics, use_cache=False)
        target = _write_json_atomic(self.metrics.with_suffix(".summary.json"), snapshot)
        open_path(target)

    def _write_status_snapshot(self):
        target = write_status_file(self.status_file, self._collect_snapshot())
        if target:
            open_path(target)

    def _export_diagnostics_bundle(self):
        snapshot = self._collect_snapshot()
        target_path = self.status_file.with_name(self.status_file.stem + ".diagnostics.json")
        target = export_diagnostics(target_path, snapshot)
        open_path(target)

    def _check_profile(self):
        result = run_profile_check(self.config, server_name=self.server_name, codex_config=self.codex_config)
        self._last_profile_check = result
        self._update_icon()
        if self._current_preferences().get("notifications"):
            count = len(result.get("issues", []))
            self._show_balloon(
                "Profile check passed" if result.get("ok") else "Profile check found issues",
                "No issues detected." if result.get("ok") else f"{count} issue(s) recorded in status snapshot.",
                warning=not result.get("ok"),
            )

    def _update_pref_live(self, **changes):
        if not self.preferences:
            return
        with self._prefs_lock:
            updated = update_preferences(self.preferences, **changes)
        if "refresh_seconds" in changes:
            self._apply_timer(updated["refresh_seconds"])
        if self._last_snapshot is not None:
            self._last_snapshot["preferences"] = updated
            data = self._notify_data(tooltip(self._last_snapshot))
            ctypes.windll.shell32.Shell_NotifyIconW(NIM_MODIFY, ctypes.byref(data))

    def _command(self, ident):
        try:
            idle_map = {cmd_id: seconds for cmd_id, _, seconds in IDLE_PRESETS}
            retention_map = {cmd_id: days for cmd_id, _, days in RETENTION_PRESETS}
            refresh_map = {cmd_id: seconds for cmd_id, _, seconds in REFRESH_PRESETS}
            if ident == CMD_STATUS:
                self._write_status_snapshot()
            elif ident == CMD_DIAGNOSTICS:
                self._export_diagnostics_bundle()
            elif ident == CMD_PROFILE_CHECK:
                self._check_profile()
            elif ident == CMD_METRICS:
                self._open_metrics_summary()
            elif ident == CMD_FOLDER:
                open_path(self.project_dir)
            elif ident == CMD_RESTART:
                self.process.restart()
                self._last_running = True
                if self._current_preferences().get("notifications"):
                    self._show_balloon("MemoryCore AI restarted", f"New PID {self.process.pid or 'n/a'}.")
                self._update_icon()
            elif ident == CMD_PREFERENCES:
                if self.preferences:
                    save_preferences(self.preferences, load_preferences(self.preferences))
                    open_path(self.preferences)
            elif ident == CMD_CONFIG:
                if self.config and self.config.exists():
                    open_path(self.config)
            elif ident == CMD_DOCS:
                if self.docs_dir and self.docs_dir.exists():
                    open_path(self.docs_dir)
            elif ident == CMD_USAGE:
                if self.usage_report and self.usage_report.exists():
                    open_path(self.usage_report)
            elif ident == CMD_VAULT:
                if self.vault_dir:
                    open_path(self.vault_dir)
            elif ident == CMD_TOGGLE_READ_ONLY:
                prefs = self._current_preferences()
                self._update_pref_live(read_only_mode=not prefs.get("read_only_mode", False))
            elif ident == CMD_TOGGLE_PAUSE_REFRESH:
                prefs = self._current_preferences()
                self._update_pref_live(pause_refresh=not prefs.get("pause_refresh", False))
            elif ident == CMD_TOGGLE_NOTIFICATIONS:
                prefs = self._current_preferences()
                self._update_pref_live(notifications=not prefs.get("notifications", False))
            elif ident in idle_map:
                self._update_pref_live(min_idle_seconds=idle_map[ident])
            elif ident in retention_map:
                self._update_pref_live(auto_delete_after_days=retention_map[ident])
            elif ident in refresh_map:
                self._update_pref_live(refresh_seconds=refresh_map[ident])
            elif ident == CMD_RESET_PREFS:
                if self.preferences:
                    with self._prefs_lock:
                        reset_preferences(self.preferences)
                    self._apply_timer(DEFAULT_PREFERENCES["refresh_seconds"])
            elif ident == CMD_EXIT:
                ctypes.windll.user32.PostQuitMessage(0)
        except Exception as exc:
            self._record_error(f"command_{ident}", exc)

    def _wndproc(self, hwnd, message, wparam, lparam):
        if message == WM_COMMAND:
            self._command(int(wparam) & 0xFFFF)
            return 0
        if message == WM_TRAYICON and lparam in {WM_RBUTTONUP, WM_LBUTTONDBLCLK}:
            self._show_menu()
            return 0
        if message == WM_TIMER:
            self._schedule_background_refresh()
            return 0
        if message == WM_DESTROY:
            ctypes.windll.user32.PostQuitMessage(0)
            return 0
        return ctypes.windll.user32.DefWindowProcW(hwnd, message, wparam, lparam)


def parse_args(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pid", type=int, help="Attach the tray to an existing MemoryCore AI process ID.")
    parser.add_argument("--cwd", type=Path, default=Path.cwd(), help="Working directory for launched command.")
    parser.add_argument("--profile-name", help="Friendly label for this profile in tooltips and status snapshots.")
    parser.add_argument("--metrics", type=Path, help="Payload-free metrics JSONL written by monitored_native_mcp.")
    parser.add_argument("--database", type=Path, help="MemoryCore AI SQLite or SQLCipher database path for size reporting.")
    parser.add_argument("--preferences", type=Path, help="Tray preferences JSON path.")
    parser.add_argument("--config", type=Path, help="Host JSON config path (enables read-only profile check and open action).")
    parser.add_argument("--codex-config", type=Path, help="Optional Codex config.toml path for read-only profile checks.")
    parser.add_argument("--server-name", default="memorycore_ai_monitored", help="MCP server name for profile health checks.")
    parser.add_argument("--docs-dir", type=Path, help="Documentation folder to open from the tray menu.")
    parser.add_argument("--usage-report", type=Path, help="Verified lifecycle usage comparison JSON for token/savings reporting.")
    parser.add_argument("--icon", type=Path, default=default_icon_path(), help="Windows .ico file to use for the notification-area icon.")
    parser.add_argument("--vault-dir", type=Path, help="Vault folder to open from the tray menu.")
    parser.add_argument("--set-min-idle-hours", type=float, help="Set the advisory auto-generation idle delay preference.")
    parser.add_argument("--set-auto-archive-hours", type=float, help="Set the advisory auto-archive timing preference.")
    parser.add_argument("--set-auto-delete-days", type=int, help="Set the advisory auto-delete/archive-retention preference.")
    parser.add_argument("--set-refresh-seconds", type=int, help="Set the live tray status refresh interval (1..300 seconds).")
    parser.add_argument("--set-notifications", type=_parse_bool_flag, help="Enable or disable transition notifications (on/off).")
    parser.add_argument("--set-pause-refresh", type=_parse_bool_flag, help="Pause or resume background status refresh (on/off).")
    ro_group = parser.add_mutually_exclusive_group()
    ro_group.add_argument("--set-read-only", action="store_true", help="Set advisory read-only mode preference to true.")
    ro_group.add_argument("--clear-read-only", action="store_true", help="Set advisory read-only mode preference to false.")
    parser.add_argument("--reset-preferences", action="store_true", help="Reset tray preferences JSON to defaults.")
    parser.add_argument("--export-diagnostics", type=Path, help="Write a payload-free diagnostic JSON bundle and exit.")
    parser.add_argument("--status-file", type=Path, help="Optional JSON status snapshot path.")
    parser.add_argument("--keep-after-exit", action="store_true", help="Keep tray visible if the child exits.")
    parser.add_argument("--no-launch", action="store_true", help="With --status-json or --export-diagnostics, inspect without launching the child command.")
    parser.add_argument("--status-json", action="store_true", help="Print one status snapshot and exit.")
    parser.add_argument("command", nargs=argparse.REMAINDER, help="Command to launch after --.")
    args = parser.parse_args(argv)
    command = args.command
    if command and command[0] == "--":
        command = command[1:]
    if args.pid and command:
        parser.error("--pid cannot be combined with a launch command")
    if not args.pid and not command and not (args.no_launch and (args.status_json or args.export_diagnostics)):
        parser.error("provide --pid or a launch command after --")
    if args.no_launch and not (args.status_json or args.export_diagnostics):
        parser.error("--no-launch requires --status-json or --export-diagnostics")
    pref_changed = any((
        args.set_min_idle_hours is not None,
        args.set_auto_archive_hours is not None,
        args.set_auto_delete_days is not None,
        args.set_refresh_seconds is not None,
        args.set_notifications is not None,
        args.set_pause_refresh is not None,
        args.set_read_only,
        args.clear_read_only,
        args.reset_preferences,
    ))
    if pref_changed:
        if not args.preferences:
            parser.error("--set-*/--clear-read-only/--reset-preferences flags require --preferences")
        for flag, value in (
            ("--set-min-idle-hours", args.set_min_idle_hours),
            ("--set-auto-archive-hours", args.set_auto_archive_hours),
        ):
            if value is not None and not math.isfinite(value):
                parser.error(f"{flag} must be a finite number")
        if args.set_refresh_seconds is not None and not 1 <= args.set_refresh_seconds <= 300:
            parser.error("--set-refresh-seconds must be between 1 and 300")
    args.command = command
    return args


def _apply_cli_preferences(args):
    if not args.preferences:
        return
    if args.reset_preferences:
        reset_preferences(args.preferences)
    changes = {
        "min_idle_seconds": (
            round(args.set_min_idle_hours * 3600) if args.set_min_idle_hours is not None else None
        ),
        "auto_archive_after_seconds": (
            round(args.set_auto_archive_hours * 3600) if args.set_auto_archive_hours is not None else None
        ),
        "auto_delete_after_days": args.set_auto_delete_days,
        "refresh_seconds": args.set_refresh_seconds,
        "notifications": args.set_notifications,
        "pause_refresh": args.set_pause_refresh,
        "read_only_mode": True if args.set_read_only else (False if args.clear_read_only else None),
    }
    if any(value is not None for value in changes.values()):
        update_preferences(args.preferences, **changes)


def main(argv=None):
    args = parse_args(sys.argv[1:] if argv is None else argv)
    try:
        _apply_cli_preferences(args)
        if args.no_launch and not args.pid:
            process = MemoryCoreProcess(command=args.command or ["(not-launched)"])
            process.started_at = None
        else:
            process = MemoryCoreProcess(command=args.command or None, pid=args.pid, cwd=args.cwd)
        if args.status_json or args.export_diagnostics:
            started_child = False
            if process.command and not args.no_launch:
                process.start()
                started_child = True
            elif not args.no_launch:
                process.started_at = now()
            try:
                profile_check = (
                    run_profile_check(args.config, server_name=args.server_name, codex_config=args.codex_config)
                    if args.config else None
                )
                snapshot = status_snapshot(
                    process,
                    args.metrics,
                    database=args.database,
                    preferences=args.preferences,
                    usage_report=args.usage_report,
                    profile_name=args.profile_name,
                    profile_check=profile_check,
                )
                write_status_file(args.status_file, snapshot)
                if args.export_diagnostics:
                    export_diagnostics(args.export_diagnostics, snapshot)
                if args.status_json:
                    print(json.dumps(snapshot, sort_keys=True))
            finally:
                if started_child:
                    process.stop()
            return
        app = TrayApp(
            process,
            metrics=args.metrics,
            status_file=args.status_file,
            project_dir=args.cwd,
            keep_after_exit=args.keep_after_exit,
            database=args.database,
            preferences=args.preferences,
            usage_report=args.usage_report,
            icon=args.icon,
            vault_dir=args.vault_dir,
            config=args.config,
            docs_dir=args.docs_dir,
            profile_name=args.profile_name,
            codex_config=args.codex_config,
            server_name=args.server_name,
        )
        app.run()
    except (ValueError, OSError) as exc:
        raise SystemExit(str(exc)) from None


if __name__ == "__main__":
    main()
