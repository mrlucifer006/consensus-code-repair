# Example Workflow: Running Consensus Code Repair

This walkthrough shows an agent running the 5-phase `consensus-code-repair` pipeline on a polyglot product, `QuietScan`: a Flutter mobile app (`app/`), a Python Flask API (`server/`), and a small C audio plugin (`native/`).

In the commands, `ccr` is `bash <skill-dir>/scripts/ccr` (macOS/Linux) or `<skill-dir>\scripts\ccr.cmd` (Windows).

## Phase 1: Multi-Language Scan + Auditor Verification

1. **Run the Static Scanner & Import Findings**:
   ```bash
   ccr scan . scan_findings.json
   # Scan complete. Found 6 potential issues across '.' (57 files: c=2, config=9, dart=31, python=15).
   ccr import scan_findings.json
   ```

2. **Auditor Inspection & Triage**:
   - `ISSUE-001` (`vulnerabilities`, `Critical`, `FULL_DEBATE`, rule `py.flask-debug-public`): `app.run(debug=True, host='0.0.0.0')` in `server/app.py:88`.
   - `ISSUE-002` (`bugs`, `High`, `FULL_DEBATE`, rule `dart.lifecycle-leak`): `final _search = TextEditingController();` in `app/lib/screens/search.dart:21` is never disposed.
   - `ISSUE-003` (`bugs`, `Medium`, `FULL_DEBATE`, rule `dart.async-gap`): `Navigator.push(context, ...)` after `await api.login()` with no `mounted` check in `app/lib/screens/login.dart:57`.
   - `ISSUE-004` (`bugs`, `Critical`, `FULL_DEBATE`, rule `c.double-free`): `free(frame)` reached twice on the error path in `native/src/decoder.c:142`.
   - `ISSUE-005` (`vulnerabilities`, `Medium`, `FULL_DEBATE`, rule `android.cleartext-traffic`): `android:usesCleartextTraffic="true"` in `app/android/app/src/main/AndroidManifest.xml:6`.
   - `ISSUE-006` (`dead_code`, `Low`, `FAST_PATH`, Confidence `0.95`, rule `py.unused-import`): unused `import tempfile` in `server/app.py:4`.
   - *False positive filtered*: `_onPlatformMessage()` in `app/lib/native_bridge.dart` was flagged `dart.orphan-private`, but the Auditor found it registered through a `MethodChannel` handler built by code generation and marked the finding as not an issue.

## Phase 2: Triage Routing & Dual Independent Proposals

- `ISSUE-006` goes to `FAST_PATH` (no multi-agent debate needed).
- The rest go to `FULL_DEBATE`:

```bash
# Proposer Alpha: conservative fixes
ccr propose-alpha ISSUE-002 \
  --desc "Override dispose() in _SearchState and call _search.dispose() before super.dispose()." \
  --critique "Four-line change; Beta's form-controller abstraction touches every screen."

ccr propose-alpha ISSUE-004 \
  --desc "Set frame = NULL right after the first free() and guard the cleanup label." \
  --critique "Minimal and ABI-neutral; Beta's ownership refactor changes the decoder API."

# Proposer Beta: structural fixes
ccr propose-beta ISSUE-002 \
  --desc "Introduce a FormControllers mixin that owns and disposes every controller of a State." \
  --critique "Alpha fixes one screen while 11 others repeat the pattern."

ccr propose-beta ISSUE-004 \
  --desc "Single-exit cleanup: one goto cleanup label that frees each buffer exactly once." \
  --critique "Alpha's NULL assignment hides the double free but keeps two release sites."
```

## Phase 3 & 4: Web-Verified Arbitration, Patching & Guardrail Check

The Arbiter checks the Flutter `State.dispose` docs and the SEI CERT C rule MEM30-C, scores the proposals, applies the patches, and runs each ecosystem's checks:

```bash
ccr arbitrate ISSUE-002 \
  --winner hybrid \
  --rationale "Alpha's local dispose() now; Beta's mixin adopted for new screens only." \
  --citations "https://api.flutter.dev/flutter/widgets/State/dispose.html" \
  --patch-notes "flutter analyze clean; flutter test 48/48 passing." \
  --verify-cmd "flutter analyze && flutter test" \
  --security-score 90 --compat-score 98 --standards-score 96 --maint-score 93

ccr arbitrate ISSUE-004 \
  --winner beta \
  --rationale "Single-exit cleanup removes the duplicate release path entirely." \
  --citations "https://wiki.sei.cmu.edu/confluence/display/c/MEM30-C.+Do+not+access+freed+memory" \
  --patch-notes "ASan build and ctest pass; re-scan shows 0 findings in decoder.c." \
  --verify-cmd "cmake --build build && ctest --test-dir build" \
  --security-score 98 --compat-score 92 --standards-score 97 --maint-score 95
```

If a patch breaks the build or tests, revert it and record the lesson:

```bash
ccr rollback ISSUE-001 "server tests failed: waitress not installed in CI image" \
  --guardrail "Production server dependencies must be added to requirements.txt in the same patch."
```

## Phase 5: Final Report & Visual Dashboard Rendering

```bash
# Re-renders AUDIT_REPORT.md and the visual dashboard AUDIT_REPORT.html
ccr render
```

Opening `AUDIT_REPORT.html` in a browser shows the interactive Chart.js graphs (defect taxonomy, risk profile, strategy distribution), KPI metrics, the issues-per-language breakdown, and filterable finding cards with diffs.
