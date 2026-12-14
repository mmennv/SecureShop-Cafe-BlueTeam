# CET431 requirement-by-requirement assessment

**Final status terms.** COMPLETE AND VERIFIED means the stated behavior was implemented and exercised. IMPLEMENTED BUT NOT LIVE-VERIFIED means the integration passed offline but needs an authorized live service. PARTIALLY COMPLETE means some requirements or evidence remain outstanding. PENDING HUMAN TEST means the team must complete a device, team or course activity. BLOCKED means a required external artifact or access was unavailable. The historical baseline column uses its original shorter labels. The assessment covers the Fall 2026 specification and supplied Labs 7–9. The latest run reproduced all 76 tests from the extracted Final 2 ZIP and passed 83 tests after targeted changes.

| Source and requirement | Archive baseline | Implementation and evidence after work | Final status or remaining verification |
|---|---|---|---|
| Project §1, working small e-commerce app | COMPLETE. Python HTTP + SQLite with a café theme. | `app.py`, `security.js`, [architecture](ARCHITECTURE.md), all integration tests. | COMPLETE AND VERIFIED in local teaching environment. |
| Project §1, team of six with 3 Red and 3 Blue | NOT VERIFIED. ZIP had no team roster. | [Red Team handoff](RED_TEAM_FINDINGS_TEMPLATE.md). | PENDING HUMAN TEST. Team membership and roles are academic records. |
| Project §2, registration, confirmation, login/logout | COMPLETE for basic flow. Legacy pending-row handling could delete records. | `route_get('/confirm')`, `route_post('/register')`, `complete_primary_login`; registration, logout and legacy migration tests; Chrome. | COMPLETE AND VERIFIED locally. Live SMTP delivery remains manual. |
| Project §2, catalogue, detail and search/filter | COMPLETE. Existing catalogue tests. | `route_get` for menu/product; existing catalogue/filter checks; Chrome catalogue and detail navigation. | COMPLETE AND VERIFIED. |
| Project §2, cart persistence, quantity changes and removal | PARTIAL evidence. Baseline exercised adding and checkout. | `/cart/add` and `/cart/update`; `test_cart_update_remove_and_credit_decline_is_atomic` and browser cart. | COMPLETE AND VERIFIED. |
| Project §2, coupons plus newsletter | PARTIAL. Issuance and per-account reuse existed. | Atomic newsletter signup, recipient ownership and single use; concurrent signup, receipt discount and repeat checkout tests. | COMPLETE AND VERIFIED for local issuance and redemption. Live inbox delivery remains manual. |
| Project §2, checkout, credit, receipt and history | COMPLETE. Baseline covered price, idempotency and order history. | `route_post('/checkout')`, `BEGIN IMMEDIATE`, rollback check, observed approval in Chrome, owner-filtered receipt tests. | COMPLETE AND VERIFIED. |
| Project §2, account profile and order privacy | COMPLETE for known paths. | Ownership SQL plus PEP, existing escaped profile and order access tests, role-aware cases. | COMPLETE AND VERIFIED. |
| Project §2, Admin user/product/coupon | PARTIAL verification. Existing role and audit tests. | `must_admin`, role-change re-authentication, normal management integration test, Admin browser audit view. | COMPLETE AND VERIFIED locally. |
| Project §2, usability on desktop and mobile | PARTIAL. Responsive CSS in archive, device verification pending. | Label improvements, desktop Chrome, 390px viewport, menu and login. | PARTIALLY COMPLETE. Physical devices, Safari and comprehensive accessibility checks remain manual. |
| Project §3, all taught security topics across relevant features | PARTIAL. Coverage matrix and existing app tests. | [Coverage matrix](SECURITY_COVERAGE.md) traces supplied topics, relevant routes, tests and remaining exposures. | PARTIALLY COMPLETE. Earlier lab materials and the complete topic list were unavailable. |
| Project §3 and §4, insecure/secure evidence per topic and fix verified findings | PARTIAL. Archive contained a historical comparison and independent remediation notes. | [Defense evidence](ATTACK_EVIDENCE.md), tests, actual scanners, [remediation report](REMEDIATION_REPORT.md). | PARTIALLY COMPLETE. Ten historical comparison records were checked at their upstream revision. Current evidence verifies the protected application. Current all-topic paired demonstrations remain open. |
| Project §4, independent Red Team exercise | OUT OF SCOPE for this assessment. | No Blue Team execution assigned. Blue Team remediation applies only after a genuine finding is provided. | OUT OF SCOPE. Excluded from the Blue Team acceptance result. |
| Project §5, Git history | MISSING in ZIP. | Local release work is on `codex/blue-team-final-verification`, branched from the previous verified revision. | PARTIALLY COMPLETE. Original team contribution history and publication remain external. |
| Project §5, README and test accounts / architecture | PARTIAL. Older links and password notes. | Updated [README](../README.md), test account seeder and [architecture](ARCHITECTURE.md). | COMPLETE AND VERIFIED. |
| Project §5, 8–12 page design report and full matrix | PARTIAL. Draft and matrix existed. | New [report](SECURITY_DESIGN_BLUE_TEAM.pdf), [editable source](SECURITY_DESIGN_BLUE_TEAM.md), [matrix](SECURITY_COVERAGE.md). | COMPLETE AND VERIFIED for supplied topics. |
| Project §5, Blue Team attack evidence | PARTIAL historical evidence. | [Defense evidence](ATTACK_EVIDENCE.md) and [paired report](FINAL_PAIRED_EVIDENCE_REPORT.md). | SCOPED LOCAL VERIFICATION COMPLETE. All 46 property comparisons passed. The independent report is outside this scope. |
| Project §6 and rubric, 10–15 minute demo with Q&A | PARTIAL materials. | [12-minute script](DEMO_SCRIPT.md), Q&A and actual local checks. | PARTIALLY COMPLETE. Team live demonstration and individual discussion are external. |
| Phase 1, first working version, requirements, design and threat model | PARTIAL provenance. Independent review documents existed. | [Phase 1 summary](PHASE_1_SUMMARY.md), architecture, threat model, baseline evidence. | COMPLETE AND VERIFIED for the supplied design and software. Original discussion and instructor feedback unavailable. |
| Phase 2, finish and incorporate Phase 1 feedback | PARTIAL. No instructor feedback included. | [Phase 2 summary](PHASE_2_SUMMARY.md), fixes, final checks, sanitized ZIP. | PARTIALLY COMPLETE overall. See manual and course-dependent items. |
| Lab 7, six models and combination policy | PARTIAL. Simple role and ownership checks. | `authorization.py`, `authorization_demo.py`, PEPs, real lab sharing state; policy and HTTP cases. | COMPLETE AND VERIFIED for documented café examples. |
| Lab 8, optional SAML | MISSING. | `saml_security.py`, `manage_saml.py`, shared local login, signed offline fixtures. | IMPLEMENTED BUT NOT LIVE-VERIFIED. Signed offline fixtures passed. PENDING LIVE IDP TEST. |
| Lab 9, Bandit, Semgrep and Docker ZAP | MISSING. | Both scan scripts, static rule fixture tests, passive HTML and JSON evidence where executed. | COMPLETE AND VERIFIED for the documented tool scope. See the [scan review](LAB_9_SCAN_REPORT.md). |
| Project §8, ethics and citations | PARTIAL. Existing dependencies listed; authorization for course exercise is external. | [Third-party credits](THIRD_PARTY_CREDITS.md), controlled test data and source handling, Red Team handoff. | Technical scope documented. Team attestation and submission are external. |

## Verification dependencies

- **BLOCKED** for historical Phase 1 instructor feedback and the full list of earlier course labs because those records were unavailable.
- **SCOPED LOCAL VERIFICATION COMPLETE** for 46 paired comparisons. Read each model scope before interpreting its result as attack evidence.
- **PENDING HUMAN TEST** for Safari, Apple Passwords / Touch ID, hardware keys, physical mobile browsers, live SMTP and team presentation.

Read the [final verification summary](FINAL_SECURITY_VERIFICATION.md) with the independent baseline, final run and linked scanner output.

Use the [external handoff](EXTERNAL_VERIFICATION_HANDOFF.md) to record the owner, steps, expected result, evidence and status of external items.

## Topic evidence follow-up

The Completion package's 83/83 result was independently reproduced from an extracted copy. The new test-only work expanded local verification to 89 tests and a 35-topic index. Secure-side assertions passed for every indexed topic. The existing checkout, role policy, SAML and MFA application implementations were unchanged.

The current pairing requirement from §§3–4 stays **PARTIALLY COMPLETE**. Ten upstream comparison results have historical provenance and current protected-side sections have reproducible evidence. No fresh vulnerable-side demonstrations were run. [Per-topic gap table](../evidence/topic-verification/gaps.md) · [Evidence release status](SECURITY_EVIDENCE_RELEASE.md)

## Final Blue Team requirement audit

The authoritative materials are the supplied CET431 Fall 2026 brief and Labs 7, 8 and 9. The ZIP contained no earlier course lab materials. The feature requirements in §2 stayed implemented and the application source stayed unchanged while the final local suite expanded to 136 tests. Live device checks remain scoped as in the table.

- §§3–4 local self-testing and coverage · **Secure-side verification passed.** The [46-topic evidence crosswalk](../evidence/final-quality-gate/summary.md) ties each requirement to the control, source, case and observation.
- §§3–4 contemporaneous naive/secure pairs · **SCOPED LOCAL VERIFICATION COMPLETE.** All 46 pairs passed. The strict runner returned exit 0 after writing the [paired report](FINAL_PAIRED_EVIDENCE_REPORT.md).
- §§5–6 Blue Team documentation and demo preparation · **Verified for the supplied materials.** The current 12-page design, matrices and demo notes label local outcomes and external dependencies.
- §4 independent Red Team execution and report · **OUT OF SCOPE** for this Blue Team assessment.
- Final-verified ZIP · The local gate passed. The archive includes the commands and scoped evidence for all 46 comparisons.
