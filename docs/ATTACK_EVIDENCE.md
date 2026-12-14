# Defense and attack-evidence report

The [coverage matrix](SECURITY_COVERAGE.md) indexes defenses by scenario. Current evidence comes from disposable SQLite databases, local HTTP status assertions, signed fixtures, a local Chromium smoke test and the scan records. The [test report](TEST_RESULTS.md) links the measured output.

The original ZIP contained a historical comparison summary, transcripts and a separate F1–F4 review. The summary reported ten paired cases. This project’s current run did not recreate the vulnerable service or replay that historical harness. The summary below describes the underlying control distinction, and each current result refers to a defensively verified behavior.

| Scenario | What a naive design trusts | Current SecureShop evidence |
|---|---|---|
| Search broadening | Concatenated input determines SQL syntax. | The search result remains scoped to the supplied literal. `test_sql_query_input_does_not_expand_search`. |
| Altered transaction total | Browser-supplied price becomes the charge. | Receipt total is calculated from stored product values. `test_price_is_always_from_database`. |
| Checkout repeat | Retried submit debits twice. | Same key resolves to the same receipt and one debit. `test_checkout_replay_returns_same_order_no_second_debit`. |
| Order exposure | Order number alone confers access. | Other customer receives HTTP 404. `test_idor_and_admin_denied`. |
| Admin exposure | A hidden link protects staff functions. | Customer receives 403. Admin can use the requested features. `test_admin_can_maintain_products_coupons_and_customers`. |
| CSRF | Any request carrying a session cookie can write. | Missing/invalid token returns 403. `test_csrf_missing_blocks_writes`, `test_headers_and_malformed_fields`. |
| Newsletter leakage or reuse | Code is displayed to the submitter and can discount repeatedly. | Code stays out of the HTTP response. Other account and repeat eligible account receive 400 at checkout. Newsletter integration tests. |
| Invalid quantity and inadequate credit | Numeric values update records without range or balance checks. | Request returns 400 and retains stock, cart and order count. Checkout and rollback integration tests. |
| Lost factor or duplicate passkey state | First factor alone authenticates the session, or a challenge survives use. | No full login before enrolled factor. At most one response completes the passkey round. Concurrent passkey and MFA integration tests. |
| Federated trust and login state | Any email, role or valid-looking assertion becomes a local user. | Wrong bound identity, bad signature, and replay return a rejection; signed mapped customer receives only customer access. `test_saml.py`. |

The archive contains the original comparison artifacts for provenance. This package contains current defensive regression assertions and derived summaries, with no new offensive comparison service. Full paired comparisons for every course topic and the independent Red Team report remain open course deliverables.

## Final verification of the protected application

The expanded HTTP tests print sanitized observed outcomes. They run against an isolated instance of the protected café and use ordinary control-validation fixtures. A successful assertion here shows the behavior of the named defense. It does not demonstrate a corresponding successful attack against a naive application. [Recorded HTTP evidence](../evidence/final-verification/secure-http.txt)

| Scenario and application feature | Defensive input or action | Expected and observed outcome | Evidence reference |
|---|---|---|---|
| SQL query boundaries in public catalogue | Literal query containing punctuation and a category from the allowlist | 200 and literal result handling. The existing SQL regression checks that SQL-like input does not broaden search. | `test_catalogue_category_and_search_render_as_data`, `test_sql_query_input_does_not_expand_search` |
| HTML output and ZAP `10031` in the catalogue | `category=coffee` and literal `Café & "milk" <cream>`. Repeat with an unlisted category. | 200 twice. Search text is escaped, the selected link is a fixed café category and an unlisted category selects All. | `test_catalogue_category_and_search_render_as_data` |
| Session lifecycle and CSRF protection | Normal login and logout and a sensitive form without a matching token | The old sessions are removed, account after logout returns 401 and incorrectly scoped form requests return 403. | `test_session_rotation_removes_prior_sessions_on_login_and_logout`, `test_csrf_missing_blocks_writes` |
| Object authorization and resource path parsing | Customer views different owner's receipt, and ordinary invalid or out-of-range product/order URLs | 404. A customer requesting Admin receives 403. | `test_idor_and_admin_denied`, `test_invalid_and_unknown_resource_id_paths_return_not_found` |
| Password guessing and response parity | Eight concurrent rejected credential submissions from fixture clients | Five 401 responses and three 429 responses. Unknown identities also invoke the Argon2 verifier. | `test_concurrent_login_attempts_are_reserved_before_hash`, `test_unknown_email_login_still_runs_argon2` |
| MFA and recovery | Previously consumed recovery code, wrong TOTP and a pending session during a lockout | Invalid or previously used factor is rejected. Attempt lockout persists across a rolling-window cleanup. | `test_recovery_code_single_use_login`, `test_mfa_lockout_survives_rolling_window_reset` |
| WebAuthn parsing and replay | Normal signed local fixture plus a simulated JSON decoder exception and repeated challenge completion | Parser failures produce registration HTTP 400 and assertion HTTP 403. Repeated completions succeed exactly once per authentication round. | `test_browser_passkey_parser_exhaustion_is_rejected_with_http_response`, `test_concurrent_passkey_assertion_replay_allows_at_most_one_login` |
| Price, inventory and double debit | Two concurrent submissions of the same current checkout for one Spanish Latte | Both receipt loads return 200. Database records exactly one order, 2,499 cents and one stock decrement. | `test_simultaneous_checkout_retries_return_one_receipt_and_charge_once`, `test_price_is_always_from_database` |
| Newsletter coupon eligibility, races and single use | Simultaneous subscriptions and a coupon submitted by a different customer or already consumed by the recipient | Three subscriptions return 200 with one issuance. Both ineligible redemptions return 400. | `test_newsletter_issues_one_recipient_coupon_on_concurrent_signups` |
| SAML signed flow and replay | Two concurrent callbacks with the same legitimate signed fixture and its unused request | One HTTP 303 and one HTTP 403. Exactly one authenticated session. | `test_same_signed_callback_retried_concurrently_creates_one_session` |
| SAML XML/profile and trust | Plain DOCTYPE declaration, an extra assertion, expired pinned certificate, or an invalid authentication statement | Each specimen is rejected by the protected verifier. All signed test keys and certificates are generated in memory. | `test_acs_profile_rejects_extra_assertion_and_doctype`, `test_signed_response_with_expired_pinned_certificate_is_rejected`, `test_signed_authentication_statement_requires_context_and_valid_session_end` |

## Historical comparison inventory

The original upstream revision `f1e1322` has ten comparison summaries and ten matching result entries. Their stored flags agree on the earlier naive and secure outcomes. The historical HTTP arrays contain 13 naive and 32 secure entries. This review records the reported outcomes and source, with request fields, cookie values, raw responses and test harness omitted. The recorded comparison predates the code in this release. [Sanitized historical inventory](../evidence/completion/historical-comparison-review.txt)

| Historical comparison | Stored historical result | Current verification reference |
|---|---|---|
| Search and SQL structure | Naive result broadened, historical secure side defended | SQL injection row in the coverage matrix |
| Price change and repeated checkout | Naive charge or repeated mutation accepted, historical secure side defended | Price and checkout replay rows |
| Order ownership and Admin routing | Unprivileged access observed on naive side, historical secure side defended | IDOR and access control rows |
| Missing CSRF and weak session handling | Unsafe acceptance reported on naive side, historical secure side defended | CSRF and session security rows |
| Newsletter delivery, coupon reuse and cart quantity | Unsafe result reported on naive side, historical secure side defended | Coupon and quantity rows |

The legacy material contains no paired rows for the current Lab 7 policy combinations, signed SAML profile, WebAuthn replay and ownership, MFA lockout/recovery, or the additional timing and transaction checks. The [current coverage matrix](SECURITY_COVERAGE.md) records those gaps explicitly.

## Current secure-side verification methods

- **Unit and cryptographic fixtures.** Six published RFC 6238 SHA-1 test vectors, the local time window, the WebAuthn verifier and signed SAML trust rules were exercised. A test passing at this level verifies the checked primitive or policy, without representing an end-to-end attack. [RFC 6238, Appendix B](https://www.rfc-editor.org/rfc/rfc6238#appendix-B)
- **HTTP integration.** `python scripts/record_secure_evidence.py` runs the protected application suite using disposable SQLite and loopback. It records case outcomes, HTTP assertions and relevant database invariants with credential-bearing outputs removed. The expanded run captured source-wide quota 429 before Argon2, registration hash parity, passkey expiry 403, same-key checkout retry and distinct-key checkout status 200/400. [Current sanitized output](../evidence/completion/secure-suite.txt)
- **Static and passive tools.** Static rule-control fixtures test Semgrep matching. The ZAP baseline observes anonymously crawled responses, including the fixed `coffee` category attributes. These findings are separate from full HTTP comparison evidence or an independent Red Team report. [Scan review](LAB_9_SCAN_REPORT.md)
- **Real browser with test authenticator.** Chrome used a virtual CTAP2 authenticator and a narrow viewport. Its successful actions establish Chromium behavior in that profile. Physical-device, native passkey manager and mobile passkey cases remain pending. [Chrome evidence](../evidence/completion/browser.txt)

Current paired execution against deliberately weak implementations was not performed. Historical results are cited only as historical evidence. New, repeatable evidence in this package concerns the protected application.
