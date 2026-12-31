#!/usr/bin/env python3
# Copyright (c) 2026 Alexandru Iosif Mocanu (Sonelu). All rights reserved.
"""
Automated test suite for Athena-CLI v2.2.
Verifies command routing, help/version outputs, typo suggestions, and all 20 tools (--help & --demo).
"""

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

import athena  # noqa: E402


class TestAthenaCLI(unittest.TestCase):
    """Unit and integration tests for Athena-CLI."""

    def test_version_flag(self):
        self.assertEqual(athena.main(["--version"]), 0)
        self.assertEqual(athena.main(["-V"]), 0)
        self.assertEqual(athena.main(["version"]), 0)

    def test_help_flag(self):
        self.assertEqual(athena.main(["--help"]), 0)
        self.assertEqual(athena.main(["-h"]), 0)
        self.assertEqual(athena.main(["help"]), 0)

    def test_list_command(self):
        self.assertEqual(athena.main(["list"]), 0)

    def test_web_command(self):
        self.assertEqual(athena.main(["web"]), 0)

    def test_unknown_command_returns_error(self):
        self.assertEqual(athena.main(["nonexistent-tool-xyz"]), 1)

    def test_typo_suggestion(self):
        self.assertEqual(athena.suggest("pcpa"), "pcap")
        self.assertEqual(athena.suggest("phsh"), "phish")
        self.assertEqual(athena.suggest("headrs"), "headers")
        self.assertIsNone(athena.suggest("zzzzzzzzzzz"))

    def test_split_args_preserves_paths(self):
        args = athena.split_args('"my folder/file.txt" --demo')
        self.assertEqual(args, ["my folder/file.txt", "--demo"])

    def test_all_tool_scripts_exist(self):
        self.assertEqual(len(athena.COMMANDS), 20)
        blue = [c for c in athena.COMMANDS if c[1] == "blue"]
        red = [c for c in athena.COMMANDS if c[1] == "red"]
        self.assertEqual(len(blue), 10)
        self.assertEqual(len(red), 10)
        for name, team, rel_script, _syntax, _desc, _ex in athena.COMMANDS:
            script_path = athena.TOOLS_DIR / rel_script
            self.assertTrue(
                script_path.is_file(),
                f"Missing script for '{name}' ({team}): {script_path}",
            )

    def test_all_20_tools_help_subcommand(self):
        env = dict(os.environ, PYTHONIOENCODING="utf-8", NO_COLOR="1")
        for name, _team, _script, _syntax, _desc, _ex in athena.COMMANDS:
            with self.subTest(tool=name):
                proc = subprocess.run(
                    [sys.executable, str(BASE_DIR / "athena.py"), name, "--help"],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    env=env,
                    timeout=15,
                )
                self.assertEqual(
                    proc.returncode,
                    0,
                    f"Tool '{name} --help' failed with code {proc.returncode}: {proc.stderr}",
                )

    def test_all_20_tools_demo_execution(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = dict(
                os.environ,
                PYTHONIOENCODING="utf-8",
                NO_COLOR="1",
                ATHENA_CLI_DB_PATH=str(Path(tmp) / "cli_demo_test.db"),
            )
            for name, team, _script, _syntax, _desc, _ex in athena.COMMANDS:
                with self.subTest(tool=name, team=team):
                    proc = subprocess.run(
                        [sys.executable, str(BASE_DIR / "athena.py"), name, "--demo"],
                        cwd=tmp,
                        env=env,
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        timeout=30,
                    )
                    self.assertIn(
                        proc.returncode,
                        (0, 2),
                        f"Tool '{name} --demo' exited {proc.returncode}: {proc.stderr}",
                    )
                    self.assertFalse(
                        proc.stderr.strip(),
                        f"Unexpected stderr from '{name} --demo': {proc.stderr}",
                    )
                    self.assertGreater(
                        len(proc.stdout.strip()),
                        120,
                        f"Tool '{name} --demo' produced unexpectedly short output",
                    )


if __name__ == "__main__":
    unittest.main(verbosity=2)
