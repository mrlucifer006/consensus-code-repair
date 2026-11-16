"""Unit tests for scan_codebase.py static analysis & triage engine."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

# Add scripts directory to path
SCRIPTS_DIR = Path(__file__).resolve().parent.parent / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

import scan_codebase  # noqa: E402


class TestScanCodebase(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.workspace = Path(self.temp_dir.name)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_detect_dead_code_unused_import(self):
        test_file = self.workspace / "sample_dead.py"
        test_file.write_text(
            "import math\n"
            "import os\n"
            "\n"
            "def calculate(x):\n"
            "    return x * 2\n",
            encoding="utf-8"
        )

        findings = scan_codebase.scan_project(str(self.workspace))
        dead_code_findings = [f for f in findings if f["category"] == "dead_code"]

        self.assertTrue(any(f["symbol"] == "math" for f in dead_code_findings))
        self.assertTrue(any(f["symbol"] == "os" for f in dead_code_findings))
        for f in dead_code_findings:
            self.assertEqual(f["debate_tier"], "FAST_PATH")
            self.assertEqual(f["severity"], "Low")

    def test_detect_logic_bugs(self):
        test_file = self.workspace / "sample_bugs.py"
        test_file.write_text(
            "def append_item(val, target_list=[]):\n"
            "    target_list.append(val)\n"
            "    return target_list\n"
            "\n"
            "def unsafe_handler():\n"
            "    try:\n"
            "        x = 1 / 0\n"
            "    except:\n"
            "        pass\n",
            encoding="utf-8"
        )

        findings = scan_codebase.scan_project(str(self.workspace))
        bug_findings = [f for f in findings if f["category"] == "bugs"]

        mutable_default = [f for f in bug_findings if "mutable default" in f["title"].lower()]
        bare_except = [f for f in bug_findings if "bare" in f["title"].lower()]

        self.assertTrue(len(mutable_default) > 0)
        self.assertTrue(len(bare_except) > 0)
        for b in bug_findings:
            self.assertEqual(b["debate_tier"], "FULL_DEBATE")

    def test_detect_vulnerabilities(self):
        test_file = self.workspace / "sample_vuln.py"
        test_file.write_text(
            "import os\n"
            "SECRET_KEY = 'super_secret_password_12345'\n"
            "\n"
            "def run_cmd(user_input):\n"
            "    os.system('echo ' + user_input)\n",
            encoding="utf-8"
        )

        findings = scan_codebase.scan_project(str(self.workspace))
        vuln_findings = [f for f in findings if f["category"] == "vulnerabilities"]

        self.assertTrue(len(vuln_findings) >= 2)
        command_injection = [
            f for f in vuln_findings
            if "os.system" in f["details"] or "command injection" in f["details"].lower()
        ]
        secrets = [
            f for f in vuln_findings
            if "credential" in f["details"].lower() or "secret" in f["details"].lower()
        ]

        self.assertTrue(len(command_injection) > 0)
        self.assertTrue(len(secrets) > 0)
        for v in vuln_findings:
            self.assertEqual(v["debate_tier"], "FULL_DEBATE")

    def test_cli_execution(self):
        test_file = self.workspace / "sample_cli.py"
        test_file.write_text("import sys\nprint('hello')\n", encoding="utf-8")

        output_json = self.workspace / "findings.json"
        proc = subprocess.run(
            [sys.executable, str(SCRIPTS_DIR / "scan_codebase.py"), str(self.workspace), str(output_json)],
            capture_output=True,
            text=True
        )
        self.assertEqual(
            proc.returncode,
            0,
            msg=f"CLI failed with error code {proc.returncode}.\nSTDOUT: {proc.stdout}\nSTDERR: {proc.stderr}"
        )
        self.assertTrue(output_json.exists())

        with open(output_json, "r", encoding="utf-8") as f:
            data = json.load(f)

        self.assertIn("total_issues", data)
        self.assertIn("findings", data)


if __name__ == "__main__":
    unittest.main()
