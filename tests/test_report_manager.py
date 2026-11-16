"""Unit tests for report_manager.py consensus ledger and dashboard generator."""

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

# Add scripts directory to path
SCRIPTS_DIR = Path(__file__).resolve().parent.parent / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

from report_manager import ReportManager  # noqa: E402


class TestReportManager(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.workspace = Path(self.temp_dir.name)
        self.manager = ReportManager(self.workspace)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_init_and_empty_render(self):
        self.manager.save()
        self.assertTrue(self.manager.json_path.exists())
        self.assertTrue(self.manager.md_path.exists())
        self.assertTrue(self.manager.html_path.exists())

        md_content = self.manager.md_path.read_text(encoding="utf-8")
        html_content = self.manager.html_path.read_text(encoding="utf-8")

        self.assertIn("# Project Audit & Consensus Remediation Report", md_content)
        self.assertIn("Chart.js", html_content)
        self.assertIn("Visual Audit Dashboard", html_content)

    def test_add_issue_and_proposals(self):
        issue_id = self.manager.add_issue(
            category="vulnerabilities",
            severity="Critical",
            file_path="app/server.py",
            line=42,
            title="Hardcoded API Secret Key",
            details="Found production API key hardcoded in global variable.",
            debate_tier="FULL_DEBATE"
        )
        self.assertEqual(issue_id, "ISSUE-001")

        # Propose Alpha
        self.manager.record_proposal_alpha(
            issue_id="ISSUE-001",
            proposal_text="Load secret from os.environ.get('API_SECRET')",
            diff_snippet="--- a/server.py\n+++ b/server.py\n-SECRET='123'\n+SECRET=os.environ.get('API_SECRET')",
            critique="Minimal diff; ensures zero caller breakage."
        )

        # Propose Beta
        self.manager.record_proposal_beta(
            issue_id="ISSUE-001",
            proposal_text="Use pydantic-settings BaseSettings model with encrypted vault secrets manager",
            diff_snippet="--- a/server.py\n+++ b/server.py\n+from app.config import settings",
            critique="Completely isolates environment parsing and validates schema at startup."
        )

        with open(self.manager.json_path, "r", encoding="utf-8") as f:
            data = json.load(f)

        issue = data["issues"][0]
        self.assertIsNotNone(issue["proposal_alpha"])
        self.assertIsNotNone(issue["proposal_beta"])
        self.assertEqual(issue["status"], "IN_REVIEW")

    def test_arbitrate_and_scores(self):
        issue_id = self.manager.add_issue(
            category="bugs",
            severity="High",
            file_path="db/pool.py",
            line=88,
            title="Unclosed database connection handle on error",
            details="Connection not returned to pool when query raises exception."
        )

        self.manager.record_arbiter_decision(
            issue_id=issue_id,
            chosen_option="hybrid",
            rationale="Adopted Alpha's backward-compatible acquire signature with Beta's contextmanager cleanup.",
            web_citations="https://docs.python.org/3/library/contextlib.html",
            patch_details="Wrapped connection checkout in @contextmanager with try/finally release.",
            security_score=95,
            compatibility_score=92,
            standards_score=96,
            maintainability_score=90,
            verification_cmd="pytest tests/test_db.py"
        )

        with open(self.manager.json_path, "r", encoding="utf-8") as f:
            data = json.load(f)

        issue = data["issues"][0]
        self.assertEqual(issue["status"], "RESOLVED")
        self.assertEqual(issue["selected_resolution"]["chosen_source"], "hybrid")
        self.assertGreater(issue["selected_resolution"]["rubric_scores"]["composite_score"], 90.0)

    def test_rollback_guardrail(self):
        issue_id = self.manager.add_issue(
            category="bugs",
            severity="Medium",
            file_path="worker.py",
            line=12,
            title="Thread pool deadlocks on shutdown",
            details="Workers do not join before process exits."
        )

        self.manager.record_rollback(
            issue_id=issue_id,
            failure_reason="Patch caused timeout during test_worker_shutdown regression test.",
            learned_guardrail="Worker threads must be daemonized or shutdown timeout set < 5 seconds."
        )

        with open(self.manager.json_path, "r", encoding="utf-8") as f:
            data = json.load(f)

        issue = data["issues"][0]
        self.assertEqual(issue["status"], "REVERTED")
        self.assertEqual(len(data["guardrail_lessons"]), 1)
        self.assertIn("timeout set < 5 seconds", data["guardrail_lessons"][0]["constraint"])


if __name__ == "__main__":
    unittest.main()
