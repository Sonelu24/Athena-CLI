#!/usr/bin/env python3
# Copyright (c) 2026 Alexandru Iosif Mocanu (Sonelu). All rights reserved.
"""
Phase 2 Automated Tests for Athena-CLI v2.2:
- Shared audit_engine profiles (web, host, purple)
- Aggregated scoring, letter grades & MITRE ATT&CK matrix extraction
- Self-contained Print-to-PDF HTML, Markdown & JSON report generation
- CLI `athena audit` & persistent `~/.athena/history.db` (`athena history`)
"""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

import athena  # noqa: E402
import audit_engine  # noqa: E402


class TestAuditEngineAndCLIHistory(unittest.TestCase):
    """Tests chained audit orchestration, HTML/MD/JSON reports, and CLI history."""

    def test_audit_scoring_and_grades(self):
        score_clean, grade_clean, verdict_clean = audit_engine.compute_audit_score(0, 0, 0)
        self.assertEqual((score_clean, grade_clean, verdict_clean), (100, "A+", "HARDENED / CLEAN"))

        score_crit, grade_crit, verdict_crit = audit_engine.compute_audit_score(3, 2, 1)
        self.assertEqual(score_crit, 16)
        self.assertEqual(grade_crit, "F")
        self.assertEqual(verdict_crit, "CRITICAL RISK")

    def test_chained_audit_host_demo_and_reports(self):
        progress_log: list[tuple[int, str, str]] = []

        def _cb(idx, total, key, phase, _res):
            progress_log.append((idx, key, phase))

        audit = audit_engine.run_chained_audit(
            "host",
            demo=True,
            tools_dir=BASE_DIR / "tools",
            on_step=_cb,
        )
        self.assertEqual(audit["profile"], "host")
        self.assertEqual(len(audit["tools"]), 3)
        self.assertEqual([t["tool"] for t in audit["tools"]], ["live-ir", "sig-scan", "fim"])
        self.assertGreater(audit["critical_count"], 0)
        self.assertIn("T1505.003", audit["mitre_tags"])
        self.assertIn("T1049", audit["mitre_tags"])
        self.assertGreaterEqual(len(progress_log), 6)

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            html_out = audit_engine.write_audit_report(audit, tmp / "report.html")
            md_out = audit_engine.write_audit_report(audit, tmp / "report.md")
            json_out = audit_engine.write_audit_report(audit, tmp / "report.json")

            html_txt = html_out.read_text(encoding="utf-8")
            self.assertIn("<!DOCTYPE html>", html_txt)
            self.assertIn("@media print", html_txt)
            self.assertIn("Print / Save as PDF", html_txt)
            self.assertIn("Defensive Host &amp; Webroot Triage", html_txt)
            self.assertNotIn("https://cdn.", html_txt)

            md_txt = md_out.read_text(encoding="utf-8")
            self.assertIn("# 🦉 Athena Executive Audit Report", md_txt)
            self.assertIn("Live IR Volatile Collector", md_txt)

            parsed = json.loads(json_out.read_text(encoding="utf-8"))
            self.assertEqual(parsed["id"], audit["id"])
            self.assertNotIn("html_report", parsed)

    def test_cli_audit_and_history_lifecycle(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            db_path = tmp / "cli_history_test.db"
            html_file = tmp / "purple_demo.html"

            env = dict(
                os.environ,
                PYTHONIOENCODING="utf-8",
                NO_COLOR="1",
                ATHENA_CLI_DB_PATH=str(db_path),
            )

            # 1. Run `athena audit purple --demo -o ...`
            proc_audit = subprocess.run(
                [
                    sys.executable,
                    str(BASE_DIR / "athena.py"),
                    "audit",
                    "purple",
                    "--demo",
                    "-o",
                    str(html_file),
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
                env=env,
                timeout=60,
            )
            self.assertEqual(proc_audit.returncode, 0, proc_audit.stderr)
            self.assertIn("POSTURE GRADE:", proc_audit.stdout)
            self.assertTrue(html_file.is_file())
            self.assertIn("Full Purple Team Combined Audit", html_file.read_text(encoding="utf-8"))

            # 2. Verify web --demo profile + standalone tool recording & breach secret redaction
            proc_web = subprocess.run(
                [sys.executable, str(BASE_DIR / "athena.py"), "audit", "web", "--demo"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                env=env,
                timeout=60,
            )
            self.assertEqual(proc_web.returncode, 0, proc_web.stderr)
            self.assertIn("Offensive Web Perimeter Audit", proc_web.stdout)

            proc_tool = subprocess.run(
                [sys.executable, str(BASE_DIR / "athena.py"), "sig-scan", "--demo"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                env=env,
                timeout=20,
            )
            self.assertEqual(proc_tool.returncode, 0, proc_tool.stderr)
            self.assertEqual(
                athena._sanitize_args_for_history("breach", ["-p", "SuperSecretDemoPw!"]),
                ["-p", "<redacted>"],
            )

            # 3. Verify `athena history` lists entries & supports search
            proc_hist = subprocess.run(
                [sys.executable, str(BASE_DIR / "athena.py"), "history"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                env=env,
                timeout=10,
            )
            self.assertEqual(proc_hist.returncode, 0, proc_hist.stderr)
            self.assertIn("audit purple", proc_hist.stdout)
            self.assertIn("audit web", proc_hist.stdout)
            self.assertIn("sig-scan", proc_hist.stdout)

            proc_search = subprocess.run(
                [sys.executable, str(BASE_DIR / "athena.py"), "history", "search", "web"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                env=env,
                timeout=10,
            )
            self.assertEqual(proc_search.returncode, 0, proc_search.stderr)
            self.assertIn("audit web", proc_search.stdout)

            # 4. Verify `athena history show` works with partial prefix of audit ID
            import sqlite3
            c = sqlite3.connect(db_path)
            try:
                row = c.execute("SELECT id FROM cli_history WHERE command = 'audit purple'").fetchone()
                self.assertIsNotNone(row)
                audit_id = row[0]
            finally:
                c.close()

            proc_show = subprocess.run(
                [sys.executable, str(BASE_DIR / "athena.py"), "history", "show", audit_id[:6]],
                capture_output=True,
                text=True,
                encoding="utf-8",
                env=env,
                timeout=10,
            )
            self.assertEqual(proc_show.returncode, 0, proc_show.stderr)
            self.assertIn("Athena Executive Audit Report", proc_show.stdout)

            # 5. Verify `athena history clear`
            proc_clr = subprocess.run(
                [sys.executable, str(BASE_DIR / "athena.py"), "history", "clear"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                env=env,
                timeout=10,
            )
            self.assertEqual(proc_clr.returncode, 0, proc_clr.stderr)
            self.assertIn("Cleared 3 CLI history record(s)", proc_clr.stdout)

    def test_web_audit_engine_identical_to_cli(self):
        web_engine = BASE_DIR.parent / "Athena-Web" / "audit_engine.py"
        if web_engine.is_file():
            self.assertEqual(
                (BASE_DIR / "audit_engine.py").read_text(encoding="utf-8"),
                web_engine.read_text(encoding="utf-8"),
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)
