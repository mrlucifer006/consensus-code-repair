# Example Workflow: Running Consensus Code Repair

This walkthrough demonstrates how an agent executes the 5-phase `consensus-code-repair` pipeline on an audio/video surveillance service (`QuietScan`).

## Phase 1: AST & Call-Graph Pre-Scan + Auditor Verification

1. **Run the Static Scanner & Import Findings**:
   ```bash
   # Use the path to your skill scripts directory:
   python3 <skill-dir>/scripts/scan_codebase.py . /tmp/scan_findings.json
   python3 <skill-dir>/scripts/report_manager.py import /tmp/scan_findings.json
   ```

2. **Auditor Inspection & Triage**:
   - `ISSUE-001` (`vulnerabilities`, `Critical`, `FULL_DEBATE`, Blast Radius: 2 files): Flask `app.run(debug=True, host='0.0.0.0')` in `app.py:88`.
   - `ISSUE-002` (`bugs`, `High`, `FULL_DEBATE`, Blast Radius: 1 file): `cap = cv2.VideoCapture(0)` in `sound.py:34` acquired without `.release()` in a `finally` block or context manager.
   - `ISSUE-003` (`dead_code`, `Low`, `FAST_PATH`, Confidence: `0.95`, Blast Radius: 1 file): Unused `import tempfile` in `app.py:4`.
   - *False-Positive Filtered*: `@app.route("/health")` had 0 internal Python callers in the AST, but the Auditor recognized the Flask route decorator and kept it out of the dead-code list.

## Phase 2: Triage Routing & Dual Independent Proposals

- `ISSUE-003` is routed to `FAST_PATH` (no multi-agent debate overhead needed).
- `ISSUE-001` and `ISSUE-002` are routed to `FULL_DEBATE`:

```bash
# Proposer Alpha logs conservative fixes
python3 <skill-dir>/scripts/report_manager.py propose-alpha ISSUE-001 \
  --desc "Read FLASK_DEBUG from env (default False) and bind host via env variable." \
  --critique "Zero caller changes; Beta's WSGI rewrite requires changing Dockerfile entrypoint."

python3 <skill-dir>/scripts/report_manager.py propose-alpha ISSUE-002 \
  --desc "Wrap capture loop in try...finally: cap.release()." \
  --critique "Minimal 3-line change; avoids introducing a new wrapper class."

# Proposer Beta logs structural fixes
python3 <skill-dir>/scripts/report_manager.py propose-beta ISSUE-001 \
  --desc "Replace dev server with Waitress/Gunicorn production entrypoint and validated config dataclass." \
  --critique "Eliminates Werkzeug debugger exposure entirely in production containers."

python3 <skill-dir>/scripts/report_manager.py propose-beta ISSUE-002 \
  --desc "Create a VideoCaptureContext context manager (__enter__/__exit__) for RAII cleanup." \
  --critique "Prevents future camera handle leaks across all stream consumers."
```

## Phase 3 & 4: Web-Verified Arbitration, Patching & Guardrail Check

The Arbiter verifies Flask and OpenCV documentation online, scores the proposals, applies the fixes, runs `pytest`, and logs the decisions:

```bash
python3 <skill-dir>/scripts/report_manager.py arbitrate ISSUE-001 \
  --winner hybrid \
  --rationale "Combined Alpha's env-gated debug=False default with Beta's Waitress production server entrypoint." \
  --citations "https://flask.palletsprojects.com/en/stable/deploying/,https://waitress.readthedocs.io/" \
  --patch-notes "Disabled debug mode by default and configured waitress.serve() for production." \
  --verify-cmd "pytest tests/test_app.py" \
  --security-score 98 --compat-score 95 --standards-score 96 --maint-score 94
```

## Phase 5: Final Report & Visual Dashboard Rendering

```bash
# Re-renders both AUDIT_REPORT.md and the visual dashboard AUDIT_REPORT.html
python3 <skill-dir>/scripts/report_manager.py render
```

Opening `AUDIT_REPORT.html` in any browser displays the interactive Chart.js graphs (defect taxonomy, risk profile, strategy distribution), real-time KPI metrics, and filterable finding cards with syntax-highlighted diffs.
