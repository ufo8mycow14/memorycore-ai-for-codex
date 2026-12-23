"""Install a local monitored MemoryCore AI MCP entry for this Windows user.

This creates a dedicated synthetic vault and appends one MCP server block to the
user Codex config. It does not ingest existing chats or alter native memory.
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import time
import re
import tempfile
import tomllib
from pathlib import Path

from scripts.native_mcp import unique_object


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_HOME = Path.home() / ".codex" / "memorycore-ai-local"
PYTHON = Path(sys.executable)
BINARY = ROOT / "rust-broker" / "target" / "release" / "memorycore-ai-broker.exe"


def run(command, **kwargs):
    result = subprocess.run(command, text=True, capture_output=True, **kwargs)
    if result.returncode:
        raise SystemExit(json.dumps({
            "failed": command,
            "returncode": result.returncode,
            "stdout": result.stdout[-4000:],
            "stderr": result.stderr[-4000:],
        }, indent=2))
    return result


def mcp_entry(python, host_config, cache, metrics):
    return {
        "command": str(python),
        "args": ['-B', '-m', 'scripts.monitored_native_mcp', 'serve', '--binary', str(BINARY),
                 '--config', str(host_config), '--cache', str(cache), '--session',
                 'memorycore-ai-local', '--metrics', str(metrics)],
        "cwd": str(ROOT), "startup_timeout_sec": 120.0, "tool_timeout_sec": 60.0,
    }


def append_mcp_config(config_path, name, python, host_config, cache, metrics, *, dry_run=False):
    if not re.fullmatch(r"[A-Za-z0-9_-]+", name):
        raise ValueError("Server name must contain only letters, digits, underscores or hyphens")
    text = config_path.read_text(encoding="utf-8") if config_path.exists() else ""
    servers = tomllib.loads(text).get("mcp_servers", {})
    entry = mcp_entry(python, host_config, cache, metrics)
    header = f"[mcp_servers.{name}]"
    if name in servers:
        if servers[name].get("enabled") is False:
            raise ValueError("Existing MCP registration is disabled; configuration was not changed")
        if any(servers[name].get(key) != value for key, value in entry.items()):
            raise ValueError("Existing MCP registration differs; configuration was not changed")
        return {"changed": False, "reason": "already_present"}
    block = "\n\n# MemoryCore AI synthetic local provider; no chat ingestion.\n" + header + "\n"
    block += "\n".join(f"{key} = {json.dumps(value, ensure_ascii=False)}" for key, value in entry.items())
    candidate = text.rstrip() + block + "\n"
    tomllib.loads(candidate)
    if dry_run:
        return {"changed": False, "would_add": True, "entry": entry}
    backup = config_path.with_name(config_path.name + time.strftime(".memorycore-ai-%Y%m%d-%H%M%S") + f"-{os.getpid()}-{time.time_ns() % 1_000_000}.bak")
    if config_path.exists():
        shutil.copyfile(config_path, backup)
    config_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=config_path.name + ".", suffix=".tmp", dir=str(config_path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(candidate)
        os.replace(tmp_name, config_path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return {"changed": True, "backup": str(backup)}


def verify_mcp(python, host_config, cache, metrics):
    entry = mcp_entry(python, host_config, cache, metrics)
    requests = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-06-18", "capabilities": {},
            "clientInfo": {"name": "memorycore-setup-check", "version": "1"}}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 3, "method": "ping"},
    ]
    result = run([str(python), *entry["args"]], cwd=ROOT,
                 input="".join(json.dumps(row) + "\n" for row in requests), timeout=120)
    rows = [json.loads(line) for line in result.stdout.splitlines()]
    if (len(rows) != 3 or [row.get("id") for row in rows] != [1, 2, 3]
            or any("error" in row for row in rows)
            or rows[0].get("result", {}).get("protocolVersion") != "2025-06-18"
            or [tool.get("name") for tool in rows[1].get("result", {}).get("tools", [])] != ["memory"]
            or rows[2].get("result") != {}):
        raise ValueError("MCP startup verification failed; client configuration was not changed")
    return {"initialize": True, "memory_tool": True, "ping": True}


def diagnose_profile(home, codex_config, server_name, *, binary=None):
    """Read-only, payload-free health check for an installed synthetic local profile."""
    home = Path(home).resolve()
    codex_config = Path(codex_config).resolve()
    broker = Path(binary) if binary is not None else BINARY
    host_config = home / "host.json"
    cache = home / "model-cache"
    logs = home / "logs"
    metrics = logs / "metrics.jsonl"
    venv_python = home / "venv" / "Scripts" / "python.exe"
    issues = []

    broker_info = {"path": str(broker), "exists": broker.is_file(), "version": None}
    if broker.is_file():
        try:
            probe = subprocess.run([str(broker), "--version"], text=True, capture_output=True, timeout=15)
        except (OSError, subprocess.TimeoutExpired) as exc:
            broker_info["error"] = type(exc).__name__
            issues.append(f"Broker binary could not be executed: {type(exc).__name__}.")
        else:
            if probe.returncode == 0:
                try:
                    broker_info["version"] = json.loads(probe.stdout)
                except json.JSONDecodeError:
                    issues.append("Broker --version returned malformed JSON.")
            else:
                issues.append("Broker binary failed --version check.")
    else:
        issues.append("Broker binary is missing; run cargo build --locked --release in rust-broker/.")

    host_info = {"path": str(host_config), "exists": host_config.is_file(), "valid": False}
    database_path = home / "vault" / "memorycore-ai.sqlite3"
    if host_config.is_file():
        try:
            config = json.loads(host_config.read_text(encoding="utf-8"), object_pairs_hook=unique_object)
            if not isinstance(config, dict):
                raise ValueError("expected JSON object")
            synthetic_ok = config.get("synthetic") is True
            native_ok = config.get("backend") == "native"
            sessions = config.get("sessions", [])
            database_path = Path(config.get("database") or database_path)
            key_env = config.get("key_env")
            cipher_built = bool((broker_info.get("version") or {}).get("sqlcipher"))
            db_is_plaintext_sqlite = False
            if database_path.is_file():
                try:
                    with database_path.open("rb") as fh:
                        db_is_plaintext_sqlite = fh.read(16) == b"SQLite format 3\x00"
                except OSError:
                    db_is_plaintext_sqlite = False
            encryption_verified = bool(key_env) and cipher_built and database_path.is_file() and not db_is_plaintext_sqlite
            host_info.update({
                "valid": synthetic_ok and native_ok and isinstance(sessions, list) and bool(sessions),
                "synthetic": synthetic_ok,
                "backend": config.get("backend"),
                "session_count": len(sessions) if isinstance(sessions, list) else 0,
                "key_env_configured": bool(key_env),
                "encrypted": encryption_verified,
            })
            if key_env and not cipher_built:
                issues.append("host.json specifies key_env but broker binary was not built with SQLCipher.")
            if key_env and db_is_plaintext_sqlite:
                issues.append("host.json specifies key_env but vault database has a plaintext SQLite header.")
            if not host_info["valid"]:
                issues.append("host.json must specify synthetic=true, backend='native' and at least one session.")
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            host_info["error"] = str(exc)
            issues.append(f"host.json is unreadable or malformed: {exc}")
    else:
        issues.append("host.json is missing; run setup_local_rollout to initialise a synthetic profile.")

    db_info = {
        "path": str(database_path),
        "exists": database_path.is_file(),
        "bytes": database_path.stat().st_size if database_path.is_file() else 0,
    }
    if not db_info["exists"]:
        issues.append("Vault database does not exist; initialise it with the broker --init command.")

    cache_info = {"path": str(cache), "exists": cache.is_dir(), "models": {}}
    if cache.is_dir():
        try:
            from scripts import model_assets
        except Exception as exc:
            cache_info["models"] = {"status": "check_unavailable", "error": type(exc).__name__}
            issues.append(f"Model cache verification unavailable: {type(exc).__name__}.")
        else:
            for model_name in ("memorycore-ai/bge-small-en-v1.5-int8", "memorycore-ai/minilm-l6-range7"):
                try:
                    model_assets.reviewed_model(cache, model_name, download=False)
                    cache_info["models"][model_name] = "verified"
                except FileNotFoundError:
                    cache_info["models"][model_name] = "missing"
                    issues.append(f"Model cache asset is missing for {model_name}.")
                except ValueError:
                    cache_info["models"][model_name] = "integrity_failed"
                    issues.append(f"Model cache integrity failed for {model_name}.")
                except Exception as exc:
                    if type(exc).__name__ == "LocalEntryNotFoundError":
                        cache_info["models"][model_name] = "missing"
                        issues.append(f"Model cache asset is missing for {model_name}.")
                    else:
                        cache_info["models"][model_name] = f"check_unavailable:{type(exc).__name__}"
                        issues.append(f"Model cache verification unavailable for {model_name}: {type(exc).__name__}.")

    metrics_info = {"path": str(metrics), "exists": metrics.is_file()}
    if metrics.is_file():
        try:
            from scripts.monitored_native_mcp import summarise
            summary = summarise(metrics)
            metrics_info.update({
                "rows": summary["rows"],
                "malformed_lines": summary["malformed_lines"],
                "errors": summary["errors"],
                "packet_cache_effect": summary["packet_cache_effect"],
            })
        except OSError as exc:
            metrics_info["error"] = str(exc)

    mcp_info = {"config_path": str(codex_config), "server_name": server_name, "registered": False}
    if codex_config.is_file():
        try:
            servers = tomllib.loads(codex_config.read_text(encoding="utf-8")).get("mcp_servers", {})
            if server_name in servers:
                registered_entry = servers[server_name]
                mcp_info["registered"] = True
                mcp_info["enabled"] = registered_entry.get("enabled", True) is not False
                expected = mcp_entry(venv_python, host_config, cache, metrics)
                mcp_info["matches_profile"] = all(registered_entry.get(k) == v for k, v in expected.items())
                if not mcp_info["enabled"]:
                    issues.append(f"MCP server '{server_name}' is disabled in {codex_config}.")
                elif not mcp_info["matches_profile"]:
                    issues.append(f"MCP server '{server_name}' in {codex_config} differs from this profile.")
            else:
                issues.append(f"MCP server '{server_name}' is not registered in {codex_config}.")
        except (OSError, ValueError) as exc:
            mcp_info["error"] = str(exc)
            issues.append(f"Unable to parse Codex config {codex_config}: {exc}")
    else:
        issues.append(f"Codex config {codex_config} does not exist.")

    return {
        "schema": "memorycore-ai-profile-check/v1",
        "ok": not issues,
        "read_only": True,
        "home": str(home),
        "venv_python_exists": venv_python.is_file(),
        "broker": broker_info,
        "host_config": host_info,
        "database": db_info,
        "model_cache": cache_info,
        "metrics": metrics_info,
        "mcp_registration": mcp_info,
        "issues": issues,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--home", type=Path, default=DEFAULT_HOME)
    parser.add_argument("--codex-config", type=Path, default=Path.home() / ".codex" / "config.toml")
    parser.add_argument("--server-name", default="memorycore_ai_monitored")
    parser.add_argument("--skip-deps", action="store_true")
    parser.add_argument("--include-model-build", action="store_true", help="Also install optional ONNX conversion dependencies (model-build-requirements.txt).")
    parser.add_argument("--allow-admin", action="store_true", help="Grant allow_admin=true to the newly generated synthetic session (defaults to false).")
    parser.add_argument("--skip-models", action="store_true")
    parser.add_argument("--dry-run", action="store_true", help="Preview registration without creating files or running installers")
    parser.add_argument("--check", action="store_true", help="Run a read-only, payload-free health check on the local profile and exit")
    args = parser.parse_args()
    if args.check:
        report = diagnose_profile(args.home, args.codex_config, args.server_name)
        print(json.dumps(report, indent=2, sort_keys=True))
        if not report["ok"]:
            raise SystemExit(1)
        return
    home = args.home.resolve()
    args.codex_config = args.codex_config.resolve()
    vault = home / "vault"
    sources = home / "sources"
    cache = home / "model-cache"
    logs = home / "logs"
    host_config = home / "host.json"
    metrics = logs / "metrics.jsonl"
    venv_python = home / "venv" / "Scripts" / "python.exe"
    preview = append_mcp_config(args.codex_config, args.server_name, venv_python,
                                host_config, cache, metrics, dry_run=True)
    if args.dry_run:
        print(json.dumps({"dry_run": True, "home": str(home), "mcp_config": preview,
                          "private_chat_ingestion": False}, indent=2))
        return
    if host_config.exists():
        config = json.loads(host_config.read_text(encoding="utf-8"), object_pairs_hook=unique_object)
        if config.get("synthetic") is not True or config.get("backend") != "native":
            raise ValueError("Explicit synthetic native configuration required")
    for directory in (vault, sources, cache, logs):
        directory.mkdir(parents=True, exist_ok=True)
    if not host_config.exists():
        config = {
            "synthetic": True,
            "backend": "native",
            "database": str(vault / "memorycore-ai.sqlite3"),
            "allow_plaintext": True,
            "read_workers": 4,
            "sessions": [{
                "id": "memorycore-ai-local",
                "scope": "synthetic:memorycore-ai-local",
                "source_root": str(sources),
                "allow_admin": bool(args.allow_admin),
                "use_memories": True,
                "generate_memories": False,
                "redact_secrets": True,
                "disable_on_external_context": True,
            }],
        }
        host_config.write_text(json.dumps(config, indent=2), encoding="utf-8")
    if not BINARY.exists():
        run(["cargo", "build", "--locked", "--release"], cwd=ROOT / "rust-broker")
    if not venv_python.exists():
        run([str(PYTHON), "-m", "venv", str(home / "venv")])
    if not args.skip_deps:
        run([str(venv_python), "-m", "pip", "install", "-r", str(ROOT / "scripts" / "vector-requirements.txt")])
        if args.include_model_build:
            run([str(venv_python), "-m", "pip", "install", "-r", str(ROOT / "scripts" / "model-build-requirements.txt")])
        run([str(venv_python), "-m", "pip", "install", "-r", str(ROOT / "requirements-tokenizer.txt")])
        run([str(venv_python), "-m", "pip", "install", "-r", str(ROOT / "requirements-security-lab.txt")])
    if not args.skip_models:
        run([str(venv_python), "-B", "-m", "scripts.vector_pipeline", "download-model", "--cache", str(cache)], cwd=ROOT)
        run([str(venv_python), "-B", "-m", "scripts.vector_pipeline", "download-reranker", "--cache", str(cache)], cwd=ROOT)
    config = json.loads(host_config.read_text(encoding="utf-8"), object_pairs_hook=unique_object)
    if config.get("synthetic") is not True or config.get("backend") != "native":
        raise ValueError("Explicit synthetic native configuration required")
    database = Path(config["database"])
    if not database.exists():
        run([str(BINARY), "--init", "--config", str(host_config)])
    verification = verify_mcp(venv_python, host_config, cache, metrics)
    mcp = append_mcp_config(args.codex_config, args.server_name, venv_python, host_config, cache, metrics)
    print(json.dumps({
        "installed": True,
        "home": str(home),
        "host_config": str(host_config),
        "database": str(database),
        "source_root": str(sources),
        "metrics": str(metrics),
        "mcp_config": mcp,
        "server_name": args.server_name,
        "verification": verification,
        "restart_required": "Restart Codex or start a new task for the new MCP server to be discovered.",
        "private_chat_ingestion": False,
    }, indent=2))


if __name__ == "__main__":
    main()
