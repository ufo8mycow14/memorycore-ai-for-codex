"""Launch the MemoryCore AI Windows tray with the standard local profile."""
import argparse
import json
from pathlib import Path
import sys

from scripts import windows_tray
from scripts.native_mcp import unique_object


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_HOME = Path.home() / ".codex" / "memorycore-ai-local"
DEFAULT_SESSION = "memorycore-ai-local"
SQLCIPHER_BROKER = ROOT / "rust-broker" / "target-sqlcipher" / "release" / "memorycore-ai-broker.exe"
BROKER = ROOT / "rust-broker" / "target" / "release" / "memorycore-ai-broker.exe"


def default_broker():
    return SQLCIPHER_BROKER if SQLCIPHER_BROKER.is_file() else BROKER


def host_database(host_config):
    if host_config.exists():
        try:
            data = json.loads(host_config.read_text(encoding="utf-8"), object_pairs_hook=unique_object)
        except (OSError, ValueError) as exc:
            raise ValueError(f"Unable to read host configuration {host_config}: {exc}") from None
        if not isinstance(data, dict):
            raise ValueError(f"Unsupported host configuration {host_config}: expected a JSON object")
        database = data.get("database")
        if database is not None:
            if not isinstance(database, str) or not database.strip():
                raise ValueError(f"Unsupported host configuration {host_config}: database must be a non-empty string")
            return Path(database)
    return host_config.parent / "vault" / "memorycore-ai.sqlite3"


def default_python(home):
    venv_python = home / "venv" / "Scripts" / "python.exe"
    return venv_python if venv_python.exists() else Path(sys.executable)


def tray_argv(args):
    home = args.home.resolve()
    logs = home / "logs"
    host_config = args.config or (home / "host.json")
    cache = args.cache or (home / "model-cache")
    metrics = args.metrics or (logs / "metrics.jsonl")
    preferences = args.preferences or (home / "tray-preferences.json")
    status_file = args.status_file or (logs / "tray-status.json")
    usage_report = args.usage_report or (logs / "lifecycle-usage.json")
    vault_dir = args.vault_dir or (home / "vault")
    docs_dir = args.docs_dir or (ROOT / "docs")
    python = args.python or default_python(home)
    broker = args.binary or default_broker()
    command = [
        str(python),
        "-B",
        "-m",
        "scripts.monitored_native_mcp",
        "serve",
        "--binary",
        str(broker),
        "--config",
        str(host_config),
        "--cache",
        str(cache),
        "--session",
        args.session,
        "--metrics",
        str(metrics),
    ]
    tray = [
        "--cwd",
        str(ROOT),
        "--profile-name",
        args.profile_name or args.session,
        "--metrics",
        str(metrics),
        "--database",
        str(args.database or host_database(host_config)),
        "--preferences",
        str(preferences),
        "--config",
        str(host_config),
        "--docs-dir",
        str(docs_dir),
        "--usage-report",
        str(usage_report),
        "--status-file",
        str(status_file),
        "--vault-dir",
        str(vault_dir),
    ]
    if args.refresh_seconds is not None:
        tray.extend(["--set-refresh-seconds", str(args.refresh_seconds)])
    if args.notifications is not None:
        tray.extend(["--set-notifications", args.notifications])
    if args.pause_refresh is not None:
        tray.extend(["--set-pause-refresh", args.pause_refresh])
    if args.read_only:
        tray.append("--set-read-only")
    elif args.clear_read_only:
        tray.append("--clear-read-only")
    if args.export_diagnostics:
        tray.extend(["--export-diagnostics", str(args.export_diagnostics)])
    if args.no_launch:
        tray.append("--no-launch")
    if args.keep_after_exit:
        tray.append("--keep-after-exit")
    if args.status_json:
        tray.append("--status-json")
    if args.icon:
        tray.extend(["--icon", str(args.icon)])
    tray.extend(["--", *command])
    return tray


def parse_args(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--home", type=Path, default=DEFAULT_HOME, help="Local MemoryCore AI profile folder.")
    parser.add_argument("--session", default=DEFAULT_SESSION, help="MemoryCore AI session id.")
    parser.add_argument("--profile-name", help="Friendly label for tooltips and status snapshots.")
    parser.add_argument("--python", type=Path, help="Python executable for the monitored MCP process.")
    parser.add_argument("--binary", type=Path, help="MemoryCore AI broker executable.")
    parser.add_argument("--config", type=Path, help="Host JSON config.")
    parser.add_argument("--cache", type=Path, help="Model cache folder.")
    parser.add_argument("--metrics", type=Path, help="Payload-free metrics JSONL.")
    parser.add_argument("--database", type=Path, help="Database path for size reporting.")
    parser.add_argument("--preferences", type=Path, help="Tray preferences JSON.")
    parser.add_argument("--usage-report", type=Path, help="Verified lifecycle usage report.")
    parser.add_argument("--status-file", type=Path, help="Tray status JSON output.")
    parser.add_argument("--vault-dir", type=Path, help="Vault folder to open from the tray.")
    parser.add_argument("--docs-dir", type=Path, help="Documentation folder to open from the tray.")
    parser.add_argument("--icon", type=Path, help="Override tray icon.")
    parser.add_argument("--refresh-seconds", type=int, help="Set live tray refresh interval (1..300 seconds).")
    parser.add_argument("--notifications", choices=("on", "off"), help="Set transition notifications preference.")
    parser.add_argument("--pause-refresh", choices=("on", "off"), help="Set pause background refresh preference.")
    ro = parser.add_mutually_exclusive_group()
    ro.add_argument("--read-only", action="store_true", help="Set advisory read-only mode preference.")
    ro.add_argument("--clear-read-only", action="store_true", help="Clear advisory read-only mode preference.")
    parser.add_argument("--export-diagnostics", type=Path, help="Write a payload-free diagnostic JSON bundle and exit.")
    parser.add_argument("--no-launch", action="store_true", help="Inspect without launching the child process.")
    parser.add_argument("--keep-after-exit", action="store_true", help="Keep tray visible if the child exits.")
    parser.add_argument("--status-json", action="store_true", help="Print one status snapshot and exit.")
    parser.add_argument("--print-command", action="store_true", help="Print the generated tray argv and exit.")
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(sys.argv[1:] if argv is None else argv)
    try:
        generated = tray_argv(args)
    except ValueError as exc:
        raise SystemExit(str(exc)) from None
    if args.print_command:
        print(json.dumps(generated, indent=2))
        return
    windows_tray.main(generated)


if __name__ == "__main__":
    main()
