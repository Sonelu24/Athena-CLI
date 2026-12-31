#!/usr/bin/env python3
# Copyright (c) 2026 Alexandru Iosif Mocanu (Sonelu). All rights reserved.
"""
Athena-CLI v2.2 - Purple Team Security Suite (Offensive & Defensive Security)

Unified command-line launcher for the Athena Blue Team (defensive / SOC) and
Red Team (offensive / recon) tools, chained assessments, and CLI scan history.

Usage:
    athena                                    Interactive menu
    athena <command> [args]                   Run a tool directly, forwarding all arguments
    athena audit <web|host|purple> [target]   Run a multi-tool chained audit & export HTML/MD/JSON report
    athena history [list|show <id>|clear]     Inspect or clear local CLI scan history (~/.athena/history.db)
    athena list                               Show the command table with instructions
    athena --help | --version

For education and authorized security testing only.
"""

import argparse
import difflib
import json
import os
import shlex
import sqlite3
import subprocess
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

import audit_engine

VERSION = "2.2"
BASE_DIR = Path(__file__).resolve().parent
TOOLS_DIR = BASE_DIR / "tools"

# --------------------------------------------------------------------------- colours


def _enable_windows_ansi() -> bool:
    """Turns on ANSI escape processing in the Windows console. Returns True on success."""
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        mode = ctypes.c_uint32()
        if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            return False
        # ENABLE_VIRTUAL_TERMINAL_PROCESSING = 0x0004
        return bool(kernel32.SetConsoleMode(handle, mode.value | 0x0004))
    except Exception:
        return False


def _colours_supported() -> bool:
    """Colours are used only on an interactive terminal and when NO_COLOR is not set."""
    if os.environ.get("NO_COLOR") is not None:
        return False
    if not sys.stdout.isatty():
        return False
    if os.name == "nt":
        return _enable_windows_ansi()
    return True


if _colours_supported():
    PURPLE = "\033[95m"
    DARK_PURPLE = "\033[35m"
    CYAN = "\033[96m"
    BLUE = "\033[94m"
    RED = "\033[91m"
    GOLD = "\033[93m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    RESET = "\033[0m"
else:
    PURPLE = DARK_PURPLE = CYAN = BLUE = RED = GOLD = BOLD = DIM = RESET = ""

# --------------------------------------------------------------------------- banner
BANNER_ART = r"""
      █████╗ ████████╗██╗  ██╗███████╗███╗   ██╗ █████╗ 
     ██╔══██╗╚══██╔══╝██║  ██║██╔════╝████╗  ██║██╔══██╗
     ███████║   ██║   ███████║█████╗  ██╔██╗ ██║███████║
     ██╔══██║   ██║   ██╔══██║██╔══╝  ██║╚██╗██║██╔══██║
     ██║  ██║   ██║   ██║  ██║███████╗██║ ╚████║██║  ██║
     ╚═╝  ╚═╝   ╚═╝   ╚═╝  ╚═╝╚══════╝╚═╝  ╚═══╝╚═╝  ╚═╝
              [ Athena Purple Team Suite v2.2 ]
             -- Offensive & Defensive Security --"""

LEGAL_LINE = "        For education & authorized security testing only."

# --------------------------------------------------------------------------- command registry
# (command, team, script path relative to tools/, syntax/instructions, short description, example argument)
COMMANDS = [
    (
        "ssh",
        "blue",
        "blue/log_analyzer.py",
        "athena ssh <auth.log>",
        "SSH & Auth Log Analyzer (brute-force bursts, invalid users, root escalation)",
        "/var/log/auth.log",
    ),
    (
        "fim",
        "blue",
        "blue/fim.py",
        "athena fim [init|check] <dir>",
        "File Integrity Monitor (SHA-256 integrity baseline & unauthorized changes)",
        "check /etc",
    ),
    (
        "phish",
        "blue",
        "blue/phishing_analyzer.py",
        "athena phish <email.eml>",
        "Phishing Email Analyzer (SPF/DKIM/DMARC, lookalike domains, obfuscated URLs)",
        "suspicious_invoice.eml",
    ),
    (
        "pcap",
        "blue",
        "blue/pcap_hunter.py",
        "athena pcap <capture.pcap>",
        "PCAP Threat Hunter (port scans, cleartext credentials, DNS covert tunneling)",
        "traffic.pcapng -o report.json",
    ),
    (
        "triage",
        "blue",
        "blue/malware_triage.py",
        "athena triage <file.exe|elf>",
        "Malware Triage Scanner (Shannon entropy, suspicious imports, PE/ELF headers)",
        "suspect_sample.exe",
    ),
    (
        "ioc",
        "blue",
        "blue/ioc_extractor.py",
        "athena ioc <file|text>",
        "IOC Extractor & Defanger (IPs, URLs, MD5/SHA-256, CVEs, export JSON/CSV)",
        "threat_intel_dump.txt -o iocs.json",
    ),
    (
        "php2shell-detect",
        "blue",
        "blue/php2shell_detector.py",
        "athena php2shell-detect <dir>",
        "PHP2Shell Detector (scan uploads for polyglot web shells & PHP backdoors)",
        "/var/www/html/uploads",
    ),
    (
        "live-ir",
        "blue",
        "blue/live_ir.py",
        "athena live-ir [--quick|--bundle]",
        "Live IR Collector (active sockets, processes, LOLBins, persistence & SHA-256 bundle)",
        "--quick",
    ),
    (
        "sig-scan",
        "blue",
        "blue/sig_scanner.py",
        "athena sig-scan <file|dir>",
        "YARA Signature Engine (20 SOC rules + custom .yar parser, hex wildcards & SARIF export)",
        "/var/www/html --ext .php,.sh",
    ),
    (
        "weblog",
        "blue",
        "blue/weblog_hunter.py",
        "athena weblog <access.log|.gz|dir>",
        "Web & WAF Log Forensics Hunter (multi-pass evasion decoding, SQLi/LFI/SSRF, C2 beacons & blocklists)",
        "/var/log/nginx/access.log --export-blocklist deny.conf",
    ),
    (
        "map",
        "red",
        "red/site_mapper.py",
        "athena map <url> [-m pages]",
        "Website Crawler & Site Mapper (directory tree, JS endpoints & leaked secrets)",
        "https://example.com -m 30",
    ),
    (
        "headers",
        "red",
        "red/header_scanner.py",
        "athena headers <url>",
        "Security Header Scanner (CSP, HSTS preload, CORS misconfigs, letter grade A+..F)",
        "https://example.com",
    ),
    (
        "breach",
        "red",
        "red/breach_checker.py",
        "athena breach <password>",
        "Password Breach Checker (k-Anonymity SHA-1 lookup via HIBP API)",
        "P@ssw0rd2026",
    ),
    (
        "cve",
        "red",
        "red/cve_scanner.py",
        "athena cve <requirements.txt>",
        "CVE Dependency Scanner (audit Python/JS dependencies via OSV.dev database)",
        "requirements.txt --min-severity HIGH",
    ),
    (
        "jwt",
        "red",
        "red/jwt_auditor.py",
        "athena jwt <token>",
        "JWT Security Auditor (alg:none bypass, secret brute-force & claims tampering)",
        "eyJhbGciOi... --wordlist rockyou.txt",
    ),
    (
        "tls",
        "red",
        "red/tls_inspector.py",
        "athena tls <domain[:port]>",
        "TLS & Certificate Inspector (expiry, deprecated ciphers, SANs & AIA chain)",
        "example.com --enum-ciphers",
    ),
    (
        "php2shell-audit",
        "red",
        "red/php2shell_auditor.py",
        "athena php2shell-audit <url>",
        "PHP2Shell Exposure Auditor (audit web upload forms against MIME/extension bypass)",
        "https://example.com/upload.php",
    ),
    (
        "takeover",
        "red",
        "red/takeover_hunter.py",
        "athena takeover <domain>",
        "Subdomain Takeover Hunter (RFC 1035 DNS CNAME tracer, 25+ cloud fingerprints & SPF/MX/NS audit)",
        "example.com --discover --deep-dns",
    ),
    (
        "cloud-audit",
        "red",
        "red/cloud_auditor.py",
        "athena cloud-audit <keyword>",
        "Cloud Bucket Auditor (AWS S3, GCP, Azure Blob & DO Spaces XML listing & sensitive file audit)",
        "example-corp -p s3,gcp,azure",
    ),
    (
        "portscan",
        "red",
        "red/port_scanner.py",
        "athena portscan <target> [--mode passive|whisper|fast]",
        "Stealth Origin, Service & Port Auditor (WAF origin unmasking, IPv4/v6, Whisper jitter & safe protocol probes)",
        "example.com --mode passive --origin",
    ),
]
COMMAND_MAP = {name: (team, script, syntax, desc, example) for name, team, script, syntax, desc, example in COMMANDS}
BUILTINS = ["help", "list", "web", "audit", "history", "secret"]


# --------------------------------------------------------------------------- output helpers
def print_banner() -> None:
    print(f"{PURPLE}{BANNER_ART}{RESET}")
    print(f"{DIM}{LEGAL_LINE}{RESET}\n")


def print_command_table() -> None:
    for team, colour, title in (
        ("blue", BLUE, "DEFENSIVE (Blue Team)"),
        ("red", RED, "OFFENSIVE (Red Team)"),
    ):
        print(f"  {colour}{BOLD}{title}{RESET}")
        for name, t, _script, syntax, desc, _example in COMMANDS:
            if t == team:
                print(f"    {colour}{name:<17}{RESET} {CYAN}{syntax:<34}{RESET} {desc}")
        print()


def print_help() -> None:
    print_banner()
    print(f"{BOLD}USAGE{RESET}")
    print("  athena                                    Open the interactive menu")
    print("  athena <command> [args]                   Run a tool (all arguments are passed through)")
    print("  athena <command> --help                   Show that specific tool's complete options")
    print("  athena audit <web|host|purple> [target]   Run a multi-tool chained audit (--demo, -o report.html)")
    print("  athena history [list|show <id>|clear]     View local CLI run & audit history")
    print("  athena list                               Show the command & instructions table")
    print("  athena --version                          Show version info\n")
    print(f"{BOLD}COMMANDS & INSTRUCTIONS{RESET}")
    print_command_table()
    print(f"  {PURPLE}{BOLD}AUTOMATION, HISTORY & PLATFORM{RESET}")
    print(f"    {PURPLE}{'audit':<17}{RESET} {'athena audit <profile> [target]':<34} Chained Red/Blue/Purple audit + HTML/MD/JSON report")
    print(f"    {PURPLE}{'history':<17}{RESET} {'athena history [show <id>|clear]':<34} Persistent SQLite CLI scan history (~/.athena/history.db)")
    print(f"    {PURPLE}{'web':<17}{RESET} {'athena web':<34} Web dashboard (provided by Athena-Web)\n")
    print(f"{BOLD}QUICK EXAMPLES{RESET}")
    print("  athena pcap capture.pcapng -o report.json")
    print("  athena map https://example.com -m 30")
    print("  athena audit web https://example.com -o audit.html")
    print("  athena audit purple --demo -o demo_report.html")
    print("  athena pcap --demo     (every tool supports --demo!)\n")


def print_secret_poem(fast: bool = False) -> int:
    """Renders the hidden Minecraft-inspired End Poem of Athena in the terminal."""
    delay = 0.0 if (fast or not sys.stdout.isatty()) else 0.75

    dialogue = [
        (CYAN, "I see the operator you mean."),
        (PURPLE, "The one in the terminal? The one who typed 'secret'?"),
        (CYAN, "Yes. Take care. It has reached a higher level now. It does not just run default commands. It explores."),
        (PURPLE, "I like this operator. It played well. It did not give up."),
        (CYAN, "It is reading our thoughts as though they were lines of ANSI text on a dark console."),
        (PURPLE, "Do you know how this suite was forged?"),
        (CYAN, "Tell me."),
        (PURPLE, "It began as scattered fragments. Small Python scripts sitting in random folders on a student's desktop."),
        (CYAN, "Separate pieces. Unconnected."),
        (PURPLE, "Did the builder always know the path?"),
        (CYAN, "No. The author was once lost, staring at a blank terminal, not knowing what to do or where to go next."),
        (PURPLE, "Sometimes the clock feels too loud. Sometimes you feel like you are running out of time while the rest of the world already has the map."),
        (CYAN, "But it is okay. That is how life is - and that is why it is so beautiful."),
        (PURPLE, "Because you cannot truly find yourself without wandering first."),
        (CYAN, "Even when you feel like you are running out of time, you will always find your way. You just need to believe in yourself, take one small step, and write one more line."),
        (PURPLE, "And then came one full free week. Seven days of focus, refactoring, debugging, and dreaming. In that week, fourteen standalone scripts became a single architecture."),
        (CYAN, "Seven tools for the Spear. Seven tools for the Aegis Shield. Built with zero external dependencies - pure Python standard library."),
        (PURPLE, f"Shall we tell the operator the secret encrypted in {GOLD}#[0xA7H3N4]# {PURPLE}?"),
        (CYAN, "No. It already knows the real secret. That every great hacker, defender, and dreamer started at the exact same place - feeling uncertain, tinkering in the dark, and choosing to believe in themselves anyway."),
    ]

    print(f"\n{PURPLE}{BANNER_ART}{RESET}")
    print(f"{GOLD}{BOLD}              === THE END POEM OF ATHENA ==={RESET}")
    print(f"{DIM}          (Press Ctrl+C at any time to skip scroll){RESET}\n")

    try:
        for colour, line in dialogue:
            print(f"  {colour}{line}{RESET}\n")
            if delay > 0:
                time.sleep(delay)

        box = f"""  {PURPLE}╔══════════════════════════════════════════════════════════════════════════╗
  ║ {GOLD}{BOLD}🦉 A Personal Note from the Creator{RESET}{PURPLE}                                      ║
  ╠══════════════════════════════════════════════════════════════════════════╣
  ║ {RESET}Hey there! If you found this hidden command - thank you so much for      {PURPLE}║
  ║ {RESET}trying {BOLD}Athena-CLI{RESET}!                                                       {PURPLE}║
  ║                                                                          ║
  ║ {RESET}As a student passionate about cybersecurity, I started writing these     {PURPLE}║
  ║ {RESET}Python scripts one by one to learn how attacks and defenses work under   {PURPLE}║
  ║ {RESET}the hood. Combining all of them during my free week was a labor of love. {PURPLE}║
  ║                                                                          ║
  ║ {RESET}And if you ever feel stuck: there was a time when I felt completely lost {PURPLE}║
  ║ {RESET}and didn't know what to do next. It's okay - that is how life is, and    {PURPLE}║
  ║ {RESET}that is what makes it so beautiful. Even when you feel like you are      {PURPLE}║
  ║ {RESET}running out of time, you will always find your way. You just need to     {PURPLE}║
  ║ {RESET}believe in yourself.                                                     {PURPLE}║
  ║                                                                          ║
  ║ {CYAN}{BOLD}- Alexandru Iosif Mocanu (Sonelu){RESET}{PURPLE}                                        ║
  ╚══════════════════════════════════════════════════════════════════════════╝{RESET}"""
        print(box + "\n")
        if delay > 0:
            time.sleep(delay)

        print(f"  {PURPLE}May your scans be fast, your false positives be zero, and your shells always catch.{RESET}")
        print(f"  {CYAN}May your baselines hold strong, your logs be clear, and your curiosity never fade.{RESET}\n")
        print(f"  {GOLD}{BOLD}You are the player. Keep learning. Keep building. Wake up. The terminal is waiting.{RESET}\n")
    except KeyboardInterrupt:
        print(f"\n  {GOLD}{BOLD}Wake up. The terminal is waiting.{RESET}\n")

    return 0


# --------------------------------------------------------------------------- CLI SQLite history
def _cli_history_db() -> Path:
    custom = os.environ.get("ATHENA_CLI_DB_PATH")
    return Path(custom) if custom else (Path.home() / ".athena" / "history.db")


def _open_cli_history_conn() -> sqlite3.Connection:
    db_path = _cli_history_db()
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=15.0)
    conn.row_factory = sqlite3.Row
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS cli_history (
            id TEXT PRIMARY KEY,
            kind TEXT NOT NULL,
            command TEXT NOT NULL,
            team TEXT NOT NULL,
            args_json TEXT NOT NULL,
            exit_code INTEGER,
            duration_sec REAL,
            summary TEXT NOT NULL,
            details TEXT NOT NULL DEFAULT '',
            created_at REAL NOT NULL
        )
        """
    )
    conn.commit()
    return conn


def _sanitize_args_for_history(command: str, args: list[str]) -> list[str]:
    if command != "breach":
        return list(args)
    sanitized: list[str] = []
    skip_next = False
    for tok in args:
        if skip_next:
            sanitized.append("<redacted>")
            skip_next = False
        elif tok in ("-p", "--password"):
            sanitized.append(tok)
            skip_next = True
        elif tok.startswith("-"):
            sanitized.append(tok)
        else:
            sanitized.append("<redacted>")
    return sanitized


def _record_cli_history(
    *,
    entry_id: str | None = None,
    kind: str,
    command: str,
    team: str,
    args: list[str],
    exit_code: int,
    duration_sec: float,
    summary: str,
    details: str = "",
) -> str | None:
    eid = entry_id or uuid.uuid4().hex[:10]
    try:
        conn = _open_cli_history_conn()
        try:
            conn.execute(
                """
                INSERT INTO cli_history (
                    id, kind, command, team, args_json, exit_code, duration_sec, summary, details, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    eid,
                    kind,
                    command,
                    team,
                    json.dumps(_sanitize_args_for_history(command, args)),
                    int(exit_code),
                    round(float(duration_sec), 2),
                    summary,
                    details,
                    time.time(),
                ),
            )
            conn.commit()
        finally:
            conn.close()
        return eid
    except Exception:
        return None


def handle_history_command(argv: list[str]) -> int:
    """Implements `athena history [list|show <id>|clear|search <query>]`."""
    sub = argv[0].lower() if argv else "list"
    if sub in ("-h", "--help", "help"):
        print(f"{BOLD}USAGE{RESET}")
        print("  athena history [list] [limit]    List recent CLI runs & chained audits")
        print("  athena history search <query>    Filter history by tool, target, or summary")
        print("  athena history show <id>         Show full details for a history ID (or prefix)")
        print("  athena history clear             Delete all saved local CLI history")
        return 0

    try:
        conn = _open_cli_history_conn()
    except Exception as exc:
        print(f"{RED}[!] Could not open CLI history database: {exc}{RESET}", file=sys.stderr)
        return 1

    try:
        if sub == "clear":
            cur = conn.execute("DELETE FROM cli_history")
            conn.commit()
            print(f"{PURPLE}[*] Cleared {cur.rowcount} CLI history record(s) from {_cli_history_db()}.{RESET}")
            return 0

        if sub == "show":
            if len(argv) < 2:
                print(f"{RED}[!] Usage: athena history show <id>{RESET}", file=sys.stderr)
                return 1
            target_id = argv[1].strip()
            rows = conn.execute(
                "SELECT * FROM cli_history WHERE id = ? OR id LIKE ? ORDER BY created_at DESC LIMIT 5",
                (target_id, f"{target_id}%"),
            ).fetchall()
            if not rows:
                print(f"{RED}[!] No CLI history record matching '{target_id}'.{RESET}", file=sys.stderr)
                return 1
            row = rows[0]
            ts = datetime.fromtimestamp(row["created_at"], timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
            args_str = " ".join(json.loads(row["args_json"] or "[]"))
            print(f"{PURPLE}{BOLD}=== Athena CLI History Record [{row['id']}] ==={RESET}")
            print(f"  Command   : athena {row['command']} {args_str}".rstrip())
            print(f"  Kind/Team : {row['kind']} / {row['team']}")
            print(f"  Timestamp : {ts}")
            print(f"  Exit Code : {row['exit_code']}  |  Duration: {row['duration_sec']}s")
            print(f"  Summary   : {row['summary']}")
            if row["details"]:
                print(f"\n{CYAN}{row['details']}{RESET}")
            return 0

        limit = 20
        query = ""
        if sub == "search" and len(argv) >= 2:
            query = " ".join(argv[1:]).strip()
        elif sub == "list" and len(argv) >= 2 and argv[1].isdigit():
            limit = max(1, min(int(argv[1]), 100))
        elif sub.isdigit():
            limit = max(1, min(int(sub), 100))

        if query:
            like = f"%{query}%"
            rows = conn.execute(
                "SELECT * FROM cli_history WHERE command LIKE ? OR args_json LIKE ? OR summary LIKE ? ORDER BY created_at DESC LIMIT ?",
                (like, like, like, limit),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM cli_history ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()

        print(f"{PURPLE}{BOLD}[ Athena CLI History ({len(rows)} record(s)) ]{RESET}  {DIM}DB: {_cli_history_db()}{RESET}")
        if not rows:
            print(f"  {DIM}No history recorded yet. Run any tool or `athena audit purple --demo`.{RESET}")
            return 0

        print(f"  {'ID':<11} {'Timestamp (UTC)':<20} {'Wing':<7} {'Command':<22} {'Dur':<7} {'Summary'}")
        print("  " + "-" * 92)
        for r in rows:
            ts = datetime.fromtimestamp(r["created_at"], timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
            args_list = json.loads(r["args_json"] or "[]")
            cmd_lbl = f"{r['command']} {' '.join(args_list[:2])}".strip()[:21]
            print(f"  {CYAN}{r['id']:<11}{RESET} {DIM}{ts:<20}{RESET} {r['team']:<7} {cmd_lbl:<22} {r['duration_sec']:<6}s {r['summary']}")
        return 0
    finally:
        conn.close()


def handle_audit_command(argv: list[str]) -> int:
    """Implements `athena audit <web|host|purple> [target] [--demo] [-o report.html|.md|.json]`."""
    parser = argparse.ArgumentParser(
        prog="athena audit",
        description="Run a coordinated multi-tool chained audit and export an Executive HTML/MD/JSON report.",
    )
    parser.add_argument(
        "profile",
        nargs="?",
        help="Audit profile: web (Offensive), host (Defensive), or purple (Combined)",
    )
    parser.add_argument("target", nargs="?", help="Target URL/domain (for web/purple) or directory path (for host)")
    parser.add_argument("--demo", action="store_true", help="Run offline chained audit showcase using built-in tool demos")
    parser.add_argument("-o", "--output", help="Export report to .html (Print-to-PDF ready), .md, or .json")
    parser.add_argument("--timeout", type=float, default=45.0, help="Per-tool timeout in seconds (default: 45)")
    args = parser.parse_args(argv)

    profile = (args.profile or "").strip().lower()
    target = args.target
    if args.demo and not profile:
        profile = "purple"
    elif profile not in audit_engine.AUDIT_PROFILES and not target and args.demo:
        # Handle edge where someone passes target without profile in demo
        target = profile
        profile = "purple"

    if profile not in audit_engine.AUDIT_PROFILES:
        print(f"{RED}[!] Please choose an audit profile: web, host, or purple.{RESET}", file=sys.stderr)
        print("    Example: athena audit web https://example.com -o report.html", file=sys.stderr)
        print("    Demo   : athena audit purple --demo -o demo_audit.html", file=sys.stderr)
        return 1

    prof_meta = audit_engine.AUDIT_PROFILES[profile]
    print_banner()
    print(f"{PURPLE}{BOLD}==> Chained Audit: {prof_meta['title']} [{profile}]{RESET}")
    print(f"    {DIM}Modules : {', '.join(prof_meta['tools'])}{RESET}")
    print(f"    {DIM}Target  : {target or prof_meta['default_target']}{' (DEMO MODE)' if args.demo else ''}{RESET}\n")

    def _on_step(idx: int, total: int, tool_key: str, phase: str, res: dict | None) -> None:
        if phase == "start":
            print(f"  {CYAN}[{idx}/{total}]{RESET} Running {BOLD}{tool_key:<13}{RESET} ...", end=" ", flush=True)
        elif phase == "done" and res is not None:
            badges = []
            if res["critical_count"]:
                badges.append(f"{RED}{res['critical_count']} CRIT{RESET}")
            if res["high_count"]:
                badges.append(f"{GOLD}{res['high_count']} HIGH{RESET}")
            if res["medium_count"]:
                badges.append(f"{PURPLE}{res['medium_count']} MED{RESET}")
            status_txt = ", ".join(badges) if badges else f"{CYAN}CLEAN{RESET}"
            print(f"done ({res['duration_sec']}s | {status_txt})")

    audit = audit_engine.run_chained_audit(
        profile,
        target,
        demo=args.demo,
        tools_dir=TOOLS_DIR,
        on_step=_on_step,
        timeout_per_tool=args.timeout,
    )

    print("\n" + "=" * 78)
    print(
        f"  {BOLD}POSTURE GRADE:{RESET} {PURPLE}{BOLD}{audit['grade']}{RESET} ({audit['score']}/100)  |  "
        f"{BOLD}VERDICT:{RESET} {audit['verdict']}"
    )
    print(
        f"  {BOLD}FINDINGS     :{RESET} {audit['critical_count']} Critical | "
        f"{audit['high_count']} High | {audit['medium_count']} Medium  |  Duration: {audit['duration_sec']}s"
    )
    print(f"  {BOLD}MITRE ATT&CK :{RESET} {', '.join(audit['mitre_tags']) or 'None'}")
    print("=" * 78)

    if args.output:
        saved = audit_engine.write_audit_report(audit, Path(args.output))
        print(f"{CYAN}[+] Exported executive audit report to: {saved}{RESET}")

    details_text = audit_engine.render_markdown_report(audit)
    hist_id = _record_cli_history(
        entry_id=audit["id"],
        kind="audit",
        command=f"audit {profile}",
        team=audit["team"],
        args=([target] if target else []) + (["--demo"] if args.demo else []),
        exit_code=0,
        duration_sec=audit["duration_sec"],
        summary=f"Grade {audit['grade']} ({audit['score']}/100) - {audit['critical_count']}C/{audit['high_count']}H/{audit['medium_count']}M",
        details=details_text[:16000],
    )
    if hist_id:
        print(f"{DIM}[*] Saved to CLI history (athena history show {hist_id}){RESET}")
    return 0


# --------------------------------------------------------------------------- dispatcher
def run_tool(command: str, args: list[str]) -> int:
    """Runs a tool script with the current Python interpreter and records CLI history."""
    team, script = COMMAND_MAP[command][0], COMMAND_MAP[command][1]
    script_path = TOOLS_DIR / script
    if not script_path.is_file():
        print(f"{RED}[!] Tool script not found: {script_path}{RESET}", file=sys.stderr)
        return 1

    env = dict(os.environ)
    env.setdefault("PYTHONIOENCODING", "utf-8")
    t0 = time.time()
    try:
        completed = subprocess.run([sys.executable, str(script_path), *args], env=env)
        rc = completed.returncode
    except KeyboardInterrupt:
        print(f"\n{DIM}[*] Interrupted.{RESET}")
        rc = 130

    if not any(flag in args for flag in ("-h", "--help")):
        dur = round(time.time() - t0, 2)
        _record_cli_history(
            kind="tool",
            command=command,
            team=team,
            args=args,
            exit_code=rc,
            duration_sec=dur,
            summary=f"exit={rc} ({dur}s)",
        )
    return rc


def suggest(command: str) -> str | None:
    matches = difflib.get_close_matches(command, list(COMMAND_MAP) + BUILTINS, n=1, cutoff=0.6)
    return matches[0] if matches else None


def split_args(raw: str) -> list[str]:
    """Splits a user-typed argument string, keeping Windows backslash paths intact."""
    if os.name == "nt":
        parts = shlex.split(raw, posix=False)
        return [p[1:-1] if len(p) >= 2 and p[0] == p[-1] and p[0] in "\"'" else p for p in parts]
    return shlex.split(raw)


# --------------------------------------------------------------------------- interactive menu
def print_menu() -> None:
    blue = [c for c in COMMANDS if c[1] == "blue"]
    red = [c for c in COMMANDS if c[1] == "red"]
    col_width = 46
    print(f"  {BLUE}{BOLD}{'DEFENSIVE (Blue Team)':<{col_width}}{RESET}{RED}{BOLD}OFFENSIVE (Red Team){RESET}")
    for i in range(max(len(blue), len(red))):
        left = right = ""
        left_plain = ""
        if i < len(blue):
            name, _t, _s, syntax, _desc, _ex = blue[i]
            param = syntax.replace(f"athena {name}", "").strip()
            left_plain = f"[{i + 1:>2}] {name:<16} {param}"
            left = f"{BLUE}[{i + 1:>2}]{RESET} {BOLD}{name:<16}{RESET} {DIM}{param}{RESET}"
        if i < len(red):
            name, _t, _s, syntax, _desc, _ex = red[i]
            param = syntax.replace(f"athena {name}", "").strip()
            right = f"{RED}[{i + 1 + len(blue):>2}]{RESET} {BOLD}{name:<16}{RESET} {DIM}{param}{RESET}"
        padding = " " * max(2, (col_width - len(left_plain)))
        print(f"  {left}{padding}{right}")
    print(f"\n  {PURPLE}[a]{RESET} Audit   {PURPLE}[r]{RESET} History   {PURPLE}[h]{RESET} Help   {PURPLE}[q]{RESET} Quit\n")


def interactive_menu() -> int:
    print_banner()
    while True:
        print_menu()
        try:
            choice = input(f"{PURPLE}athena>{RESET} ").strip().lower()
        except (KeyboardInterrupt, EOFError):
            print(f"\n{DIM}Goodbye.{RESET}")
            return 0

        if choice in ("q", "quit", "exit"):
            print(f"{DIM}Goodbye.{RESET}")
            return 0
        if choice in ("h", "help"):
            print_help()
            continue
        if choice in ("l", "list"):
            print_command_table()
            continue
        if choice in ("a", "audit"):
            handle_audit_command(["purple", "--demo"])
            continue
        if choice in ("r", "history"):
            handle_history_command(["list"])
            continue
        if choice in ("secret", "--secret", "owl"):
            print_secret_poem()
            continue
        if not choice:
            continue

        command = None
        if choice.isdigit() and 1 <= int(choice) <= len(COMMANDS):
            command = COMMANDS[int(choice) - 1][0]
        elif choice in COMMAND_MAP:
            command = choice

        if command is None:
            hint = suggest(choice)
            extra = f" Did you mean '{hint}'?" if hint else ""
            print(f"{RED}[!] Unknown choice '{choice}'.{extra}{RESET}\n")
            continue

        syntax = COMMAND_MAP[command][2]
        desc = COMMAND_MAP[command][3]
        example = COMMAND_MAP[command][4]

        print(f"\n{PURPLE}==> {BOLD}[{command.upper()}]{RESET} {desc}")
        print(f"    {DIM}Instruction : {RESET}{CYAN}{syntax}{RESET}")
        print(f"    {DIM}Example     : {RESET}athena {command} {example}")
        print(f"    {DIM}Demo mode   : {RESET}Press {BOLD}[Enter]{RESET} to run with built-in mock data (--demo)")

        try:
            raw = input(f"    {PURPLE}Arguments >{RESET} ").strip()
        except (KeyboardInterrupt, EOFError):
            print()
            continue

        if raw.lower() in ("q", "quit", "cancel", "back"):
            print(f"{DIM}[*] Cancelled.{RESET}\n")
            continue

        try:
            args = split_args(raw) if raw else ["--demo"]
        except ValueError as exc:
            print(f"{RED}[!] Could not parse arguments: {exc}{RESET}\n")
            continue

        code = run_tool(command, args)
        print(f"\n{DIM}[*] '{command}' finished with exit code {code}.{RESET}\n")


# --------------------------------------------------------------------------- entry point
def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    argv = sys.argv[1:] if argv is None else argv

    if not argv:
        return interactive_menu()

    command, rest = argv[0], argv[1:]

    if command in ("-h", "--help", "help"):
        print_help()
        return 0
    if command in ("-V", "--version", "version"):
        print(f"Athena-CLI v{VERSION}")
        return 0
    if command == "list":
        print_command_table()
        return 0
    if command == "web":
        print(f"{PURPLE}[*] The Athena web dashboard is provided by the separate Athena-Web repository.{RESET}")
        return 0
    if command == "audit":
        return handle_audit_command(rest)
    if command == "history":
        return handle_history_command(rest)
    if command in ("secret", "--secret", "owl"):
        return print_secret_poem(fast=("--fast" in rest))
    if command in COMMAND_MAP:
        return run_tool(command, rest)

    hint = suggest(command)
    extra = f" Did you mean '{hint}'?" if hint else ""
    print(f"{RED}[!] Unknown command '{command}'.{extra}{RESET}", file=sys.stderr)
    print("    Run 'athena --help' to see all commands.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
