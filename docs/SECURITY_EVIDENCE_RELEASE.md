# Final security evidence status

This evidence revision starts from the supplied Completion ZIP. The package's 113 files matched the verified source tree byte for byte. Python 3.14.2 with SQLite 3.53.0 was used in a clean environment with the documented optional SAML requirements. The protected application and database schema are unchanged.

| Deliverable | Status | Evidence |
|---|---|---|
| Independent reproduction of the Completion ZIP | Verified, 83/83 | [Fresh 83-test baseline](../evidence/topic-verification/baseline.txt) |
| Expanded suite | Verified, 89/89, including six additional protected-app tests | [Sanitized full results](../evidence/topic-verification/secure-tests.txt) |
| Per-topic report | Protected-side assertions passed for all 35 indexed topics, using the applicable HTTP, unit, cryptographic or CLI method | [JSON](../evidence/topic-verification/results.json) · [Readable results](../evidence/topic-verification/summary.md) |
| Per-topic evidence gaps | Current naive-side executions and new pairs both zero; distinct historical references retained | [Gap table](../evidence/topic-verification/gaps.md) · [Historical record inventory](../evidence/completion/historical-comparison-review.txt) |
| Actual HTTP and persisted-state checks | Captured with synthetic fixture input descriptions and without raw cookies, tokens or response bodies | [HTTP transcript summary](../evidence/topic-verification/summary.md#captured-http-results) |
| Software security checks | Bandit and Semgrep zero findings. ZAP zero failures and three reviewed informational categories. | [Lab 9 report](LAB_9_SCAN_REPORT.md) |
| Browser validation | Local Chrome, virtual CTAP2 and responsive smoke; physical authentication and Safari/mobile remain pending | [Browser results](../evidence/topic-verification/browser.txt) |
| Blue Team live checks and external course records | Pending live IdP and SMTP, physical-device checks, Phase 1 feedback and contribution records | [Blue Team verification handoff](EXTERNAL_VERIFICATION_HANDOFF.md) |

**Interpretation.** “Secure-side pass” means every mapped assertion ran and passed. A current paired comparison is a distinct course requirement and stays pending. The archive's prior records document ten historical paired results for an earlier revision. No deliberately vulnerable service was executed or shipped in this revision.

## Blue Team-only acceptance decision

The working baseline reproduced 105 tests and 15 pairs. The 136-case suite passed with zero skips and 46 protected topics verified. The [strict paired report](FINAL_PAIRED_EVIDENCE_REPORT.md) records 46 passing comparisons, including all 31 safe educational models added for this task.

Independent Red Team work is outside this assessment. Its absence is not counted as a Blue Team failure. See the [Blue Team final quality gate](BLUE_TEAM_FINAL_QUALITY_GATE.md).
