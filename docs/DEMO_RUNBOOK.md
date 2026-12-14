# Demo runbook

1. Launch a new disposable macOS database using the [README](../README.md#run-on-macos). Keep the seed output private.
2. Open a customer profile and a separate Admin browser profile. Check the busy port and correct `localhost:8001` origin before the demo.
3. Use [the 12-minute demo script](DEMO_SCRIPT.md), [browser checklist](MANUAL_BROWSER_CHECKLIST.md) and [QA notes](QA_PREP.md).
4. Queue the [test report](TEST_RESULTS.md), [coverage matrix](SECURITY_COVERAGE.md) and [scanner output](LAB_9_SCAN_REPORT.md) for review. Use current evidence for features dependent on a live device or IdP.
5. Stop the server when finished. Preserve the original archive and any real database outside the demo directory.
