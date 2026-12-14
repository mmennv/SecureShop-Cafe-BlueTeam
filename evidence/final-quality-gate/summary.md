# Secure-side security evidence

Protected unittest cases: 136 passed, 0 failed, 0 skipped. Reported suite total: 136.

Secure-side checks passed for 46 of 46 requested topics.

Paired acceptance gate: PASS. Pair outcomes: 46 passed, 0 failed, 0 skipped/not verified.

Recorded inert baseline comparisons: 46. Historical identifiers are provenance only.

[Machine-readable results](results.json) · [Sanitized suite log](secure-tests.txt)

| ID | Security topic | Feature / endpoint | Historical naive reference | Current secure result | Current paired result |
| --- | --- | --- | --- | --- | --- |
| 1 | SQL injection | GET / (catalogue search) | sqli-search | pass | pass |
| 2 | Cross-site scripting | POST /account; GET / (catalogue) | No historical paired record in the supplied evidence | pass | pass |
| 3 | Cross-site request forgery | POST /account | csrf-profile | pass | pass |
| 4 | Insecure direct object reference | GET /order/{id} | idor-order | pass | pass |
| 5 | Broken access control | GET /admin; POST /admin/authorization | admin-no-role | pass | pass |
| 6 | Privilege escalation | POST /account; GET /admin | No historical paired record in the supplied evidence | pass | pass |
| 7 | Input validation | POST /newsletter; GET / catalogue query | No historical paired record in the supplied evidence | pass | pass |
| 8 | Security misconfiguration | GET /login; static resources and errors | No historical paired record in the supplied evidence | pass | pass |
| 9 | Password storage and hashing | POST /register; POST /login | No historical paired record in the supplied evidence | pass | pass |
| 10 | Brute-force login protection | POST /login | No historical paired record in the supplied evidence | pass | pass |
| 11 | Account enumeration resistance | POST /register; POST /login | No historical paired record in the supplied evidence | pass | pass |
| 12 | Session fixation and management | POST /login; POST /logout; GET /account | session-token | pass | pass |
| 13 | Session expiration and invalidation | GET /account; POST /logout | No historical paired record in the supplied evidence | pass | pass |
| 14 | MFA and TOTP replay | POST /mfa | No historical paired record in the supplied evidence | pass | pass |
| 15 | MFA lockout | POST /mfa | No historical paired record in the supplied evidence | pass | pass |
| 16 | Recovery code reuse | POST /mfa; POST /mfa/recovery | No historical paired record in the supplied evidence | pass | pass |
| 17 | WebAuthn challenge replay | POST /passkey/auth/finish | No historical paired record in the supplied evidence | pass | pass |
| 18 | WebAuthn Origin and RP ID verification | POST /passkey/auth/finish verifier | No historical paired record in the supplied evidence | pass | pass |
| 19 | DAC | GET /order/{id}; educational café records | No historical paired record in the supplied evidence | pass | pass |
| 20 | MAC | Lab 7 restricted sharing and record writes | No historical paired record in the supplied evidence | pass | pass |
| 21 | RBAC | Admin and Lab 7 approval | No historical paired record in the supplied evidence | pass | pass |
| 22 | ABAC | Lab 7 recipe read | No historical paired record in the supplied evidence | pass | pass |
| 23 | PBAC | POST /admin/authorization; Admin routes | No historical paired record in the supplied evidence | pass | pass |
| 24 | ReBAC | Lab 7 training guide | No historical paired record in the supplied evidence | pass | pass |
| 25 | Deny-overrides and fail-closed decisions | Lab 7 combined decisions | No historical paired record in the supplied evidence | pass | pass |
| 26 | SAML missing or invalid XML signature | POST /saml/acs (verifier) | No historical paired record in the supplied evidence | pass | pass |
| 27 | SAML trust and issuer mismatch | POST /saml/acs (verifier) | No historical paired record in the supplied evidence | pass | pass |
| 28 | SAML audience, recipient and destination | POST /saml/acs signed verifier | No historical paired record in the supplied evidence | pass | pass |
| 29 | SAML expired assertion | POST /saml/acs (verifier) | No historical paired record in the supplied evidence | pass | pass |
| 30 | SAML InResponseTo mismatch | POST /saml/acs | No historical paired record in the supplied evidence | pass | pass |
| 31 | SAML response replay | POST /saml/acs | No historical paired record in the supplied evidence | pass | pass |
| 32 | Unauthorized SAML Admin mapping | SAML account link and POST /saml/acs | No historical paired record in the supplied evidence | pass | pass |
| 33 | SAML XML assertion selection | POST /saml/acs XML verifier | No historical paired record in the supplied evidence | pass | pass |
| 34 | Price tampering | POST /cart/add; POST /checkout | price-tampering | pass | pass |
| 35 | Invalid cart quantity | POST /cart/update | negative-qty | pass | pass |
| 36 | Coupon reuse | POST /checkout | coupon-reuse | pass | pass |
| 37 | Discount manipulation | POST /admin/coupon | No historical paired record in the supplied evidence | pass | pass |
| 38 | Unauthorized order access | GET /orders; GET /order/{id} | idor-order | pass | pass |
| 39 | Checkout replay and double charging | POST /checkout | checkout-replay | pass | pass |
| 40 | Double charging | POST /checkout with two different request keys | No historical paired record in the supplied evidence | pass | pass |
| 41 | Insufficient store credit | POST /checkout with available coupon | No historical paired record in the supplied evidence | pass | pass |
| 42 | Concurrent checkout and race conditions | POST /checkout across two requests | No historical paired record in the supplied evidence | pass | pass |
| 43 | Stock integrity under concurrent buyers | POST /checkout for the last available unit | No historical paired record in the supplied evidence | pass | pass |
| 44 | Semgrep SQL f-string rule | Static Python rule and test controls | No historical paired record in the supplied evidence | pass | pass |
| 45 | Bandit Python checks | Static protected-source scan | No historical paired record in the supplied evidence | pass | pass |
| 46 | HTTP response headers and ZAP baseline | Catalogue, login, anonymous session and static routes | No historical paired record in the supplied evidence | pass | pass |

## Captured HTTP results

| Topic IDs | Method and endpoint | Fixture input | Expected HTTP | Observed HTTP | Redirect handling | Verified state |
| --- | --- | --- | --- | --- | --- | --- |
| 10 | POST /login | invalid fixture credential below its quota | 401 | 401 | Follow enabled | Eight requests: five 401, three 429, and five recorded attempts. |
| 10 | POST /login | same fixture credential after quota | 429 | 429 | Follow enabled | Eight requests: five 401, three 429, and five recorded attempts. |
| 39 | POST /checkout | first fixture checkout request | 200 | 200 | Follow enabled | The same receipt was returned; one order, charge and stock change persisted. |
| 39 | POST /checkout | legitimate retry of the same fixture checkout | 200 | 200 | Follow enabled | The same receipt was returned; one order, charge and stock change persisted. |
| 36 | POST /checkout | first eligible coupon redemption | 200 | 200 | Follow enabled | The second redemption was declined as already used. |
| 36 | POST /checkout | same fixture coupon a second time | 400 | 400 | Follow enabled | The second redemption was declined as already used. |
| 14 | POST /mfa | valid factor for the pending fixture | 200 | 200 | Follow enabled | The first factor completion reached only its own account. |
| 14 | POST /mfa | previously accepted fixture time step | 401 | 401 | Follow enabled | The first factor completion reached only its own account. |
| 15 | POST /mfa | first invalid fixture factor | 401 | 401 | Follow enabled | Five initial failures and active lock remained across request-log cleanup. |
| 15 | POST /mfa | invalid fixture factor after lockout | 429 | 429 | Follow enabled | Five initial failures and active lock remained across request-log cleanup. |
| 34 | POST /checkout | fixture with a conflicting submitted total of one cent | 200 | 200 | Follow enabled | The persisted charge was 2499 cents, from catalogue pricing. |
| 1 | GET / | existing structured-looking search fixture | 200 | 200 | Follow enabled | The search did not broaden to include the Spanish Latte fixture. |
| 2 | GET /account | saved markup-like fixture shown in account view | 200 | 200 | Follow enabled | Profile data was escaped and Content-Security-Policy was present. |
| 31 | POST /saml/acs | accepted signed fixture callback | 303 | 303 | Original response | Exactly one authenticated fixture session was stored. |
| 31 | POST /saml/acs | duplicate delivery of the same fixture callback | 403 | 403 | Original response | Exactly one authenticated fixture session was stored. |
| 37 | POST /admin/coupon | discount percentage 0 | 400 | 400 | Follow enabled | No out-of-range coupon row was created. |
| 37 | POST /admin/coupon | discount percentage 91 | 400 | 400 | Follow enabled | No out-of-range coupon row was created. |
| 43 | POST /checkout | last-unit fixture round 1, accepted receipt | 200 | 200 | Follow enabled | Each of three rounds sold exactly one item, kept stock at zero, debited one buyer 2,500 cents and left the other balance unchanged. |
| 43 | POST /checkout | last-unit fixture round 1, stock rejection | 400 | 400 | Follow enabled | Each of three rounds sold exactly one item, kept stock at zero, debited one buyer 2,500 cents and left the other balance unchanged. |
| 43 | POST /checkout | last-unit fixture round 2, accepted receipt | 200 | 200 | Follow enabled | Each of three rounds sold exactly one item, kept stock at zero, debited one buyer 2,500 cents and left the other balance unchanged. |
| 43 | POST /checkout | last-unit fixture round 2, stock rejection | 400 | 400 | Follow enabled | Each of three rounds sold exactly one item, kept stock at zero, debited one buyer 2,500 cents and left the other balance unchanged. |
| 43 | POST /checkout | last-unit fixture round 3, accepted receipt | 200 | 200 | Follow enabled | Each of three rounds sold exactly one item, kept stock at zero, debited one buyer 2,500 cents and left the other balance unchanged. |
| 43 | POST /checkout | last-unit fixture round 3, stock rejection | 400 | 400 | Follow enabled | Each of three rounds sold exactly one item, kept stock at zero, debited one buyer 2,500 cents and left the other balance unchanged. |
| 4, 38 | GET /orders | second customer order history | 200 | 200 | Follow enabled | History contains exactly the active customer receipt. |
| 4, 38 | GET /order/{fixture-id} | receipt belongs to the first customer | 404 | 404 | Follow enabled | History contains exactly the active customer receipt. |
| 5, 6 | POST /account | valid display name with unsupported role and balance fields | 200 | 200 | Follow enabled | Only the display name changed. Customer role and 10,000-cent balance stayed unchanged. |
| 5, 6 | GET /admin | same customer session after profile save | 403 | 403 | Follow enabled | Only the display name changed. Customer role and 10,000-cent balance stayed unchanged. |
| 13 | GET /account | signed-in fixture after its session expires | 401 | 401 | Follow enabled | A new anonymous session replaced the expired one. Account balance stayed unchanged. |
| 36, 41 | POST /checkout | one item and a valid 10% coupon with zero available cents | 400 | 400 | Follow enabled | Zero orders and coupon uses; stock, balance and cart quantity unchanged. |
| 3 | POST /account | display name update without a form token | 403 | 403 | Follow enabled | The existing profile display name stayed unchanged. |
| 35 | POST /cart/update | set quantity to 101 | 400 | 400 | Follow enabled | The existing cart quantity remained 1. |

## Defenses exercised by mapped assertions

| ID | Cause | Implemented defense | Code reference | Assertion exercised |
| --- | --- | --- | --- | --- |
| 1 | Input treated as SQL syntax | Bound query parameters and literal search matching | app.py::route_get | Search input remains literal and does not broaden results. |
| 2 | Profile or search data allowed to form executable HTML or uncontrolled attributes | HTML encoding, fixed catalogue categories and a restrictive CSP | app.py::escape, App.route_get, App.end_headers | Markup-like profile text is encoded. The selected catalogue category stays within the allowlist. |
| 3 | Cookie presence alone accepted as write intent | Per-session token compared before protected writes | app.py::App.parse_post | Removing the form token produces 403 and leaves the stored profile unchanged. |
| 4 | Order ID looked up outside its customer scope | Owner-filtered SQL and a separate ownership policy | app.py::App.route_get; authorization.py::dac | Other-customer receipt returns 404. Unrelated order IDs stay out of active history. |
| 5 | Staff access decided only by navigation or an unverified role | Backend Admin and policy guards | app.py::App.must_admin; authorization.py::policy_decision_point | The customer receives 403 at staff routes. Allowed staff actions are audited. |
| 6 | Customer profile parameters allowed to mutate roles and balances | Account update writes the display name only. Admin endpoints check the local role. | app.py::App.route_post, App.must_admin | Display name updates. Customer role and existing balance persist. Admin remains 403. |
| 7 | Ambiguous form or query parameters and malformed tokens | Bound request size and reject duplicate or malformed values | app.py::App.parse_form, App.parse_post, App.request_url | Duplicate fields, duplicate query values and malformed token requests return the asserted errors. |
| 8 | Response omissions or parser differences weaken browser protections | Shared security headers, constrained permissions and no-store response handling | app.py::App.end_headers, App.parse_form | Header and malformed-form assertions pass. Passive scan results are separate. |
| 9 | Plaintext or fast digest retained instead of a password hash | Argon2id with per-record salts and dedicated password verifier | auth_security.py::hash_password, verify_password | Fixture database holds Argon2id data. Registration performs one password hash for either branch. |
| 10 | No source/identity budgets before expensive verification | Atomic IP and IP/identity reservations before the verifier | app.py::reserve_attempt, ip_budget, App.route_post | At the source quota the route returns 429 without a verifier call. The concurrent credential budget is also enforced. |
| 11 | Different status, text, or password-hash work for existing and new addresses | Uniform response for valid registration attempts and dummy Argon2 verification for unknown logins | app.py::App.route_post; auth_security.py::verify_password | Same 200 bodies for valid taken/new fixtures, one hash each and one confirmation. Unknown login verifies a dummy hash. |
| 12 | Retained session token or permissive browser cookie behavior | Random hashed sessions, cookie flags, token rotation and invalidation | app.py::App.get_session, App.rotate_session, App.session_cookie | Both prior session rows are removed during rotation. Signed-out account access returns 401. |
| 13 | Expired or signed-out session still authorizes access | Time-bound cookie lookup, anonymous session replacement and logout rotation | app.py::App.get_session, App.rotate_session | Expired authenticated fixture receives 401 and a fresh anonymous session without changing account state. |
| 14 | Factor not tied to the pending identity or timestep | Pending local identity, monotonic timestep and atomic completion | auth_security.py::totp_at; app.py::verify_mfa_code, App.route_post | Published time vectors agree. A previously used verification code returns 401. |
| 15 | Failure state cleared before the lock expires | Persistent per-account throttle and transactionally enforced lock | app.py::record_mfa_failure, mfa_lock_seconds, App.route_post | Five invalid factors return 401 and the next attempt returns 429 after older attempt data expires. |
| 16 | Reusable or unrevoked recovery code | Hashed codes consumed once and entire old code set revoked upon regeneration | app.py::verify_mfa_code, issue_recovery_codes | Reused and replaced codes are rejected. Another unused fixture code still works. |
| 17 | Retained challenge or independent sessions created by a retry | Atomically claim the stored challenge once and verify the signed assertion | app.py::App.claim_passkey_challenge; passkey_security.py::verify_assertion | The concurrent assertion test completes exactly one valid session per round. Wrong purpose or challenge rejects. |
| 18 | Assertion accepted for the wrong browser origin or relying party | Exact origin comparison and authenticator RP hash check | passkey_security.py::client_data, parse_authenticator_data | Valid local origin/RP pass. Wrong loopback origin port and wrong RP name each fail an independent check. |
| 19 | Unscoped ownership and reader grants | Check the local owner or recorded read grant | authorization.py::dac | Owner receipt is permitted. A peer or staff user has no access solely because of their role. |
| 20 | Grant given despite clearance or label | Required clearance and classification alignment checked regardless of a permissive DAC rule | authorization.py::mac; authorization_demo.py::SCENARIOS | Restricted external sharing and write-down are denied by MAC. |
| 21 | Any role can perform staff or conflicting work | Role permission inheritance and authorship separation | authorization.py::permissions, rbac; app.py::App.must_admin | Admin-only operations remain role-gated. Own approval is denied. |
| 22 | Work-context attributes ignored | Check department and on-duty context | authorization.py::abac | An off-duty recipient with record access is denied. |
| 23 | No central check for a staff policy decision | Central policy evaluation with explicit route enforcement | authorization.py::policy_decision_point; app.py::App.must_admin | An authorized share changes grant state. A denied share does not; regular customers cannot reach the lab. |
| 24 | Missing team and folder relationship check | Require a viewer relationship through membership and resource parent | authorization.py::rebac | Team member can read the guide, user outside the relationship cannot. |
| 25 | Allow wins a conflict or abstention is interpreted as a permit | Explicit deny takes precedence and positive authorization is required | authorization.py::combine, permits | Conflicting and absent grants deny; a relevant allow with no deny can succeed. |
| 26 | Unsigned or wrongly signed identity trusted | Pinned IdP signing certificate and unique verified signed assertion | saml_security.py::verify | Missing signature, a wrong signing key and an expired pinned certificate are rejected. |
| 27 | Signed identity accepted for a different IdP or service provider | Match exact issuer and audience, recipient and destination | saml_security.py::verify, signed_identity | A signed fixture with the wrong issuer is rejected by the configured trust profile. |
| 28 | IdP response accepted for a different service provider endpoint | Require configured SP audience, exact recipient and exact response destination | saml_security.py::verify, signed_identity | Locally signed fixtures with mismatching audience, recipient or destination are rejected. |
| 29 | Time constraints missing or skipped | Validate signed assertion, bearer and optional session expiry before login | saml_security.py::signed_identity | Expired assertions and invalid or expired session-end fields reject. |
| 30 | Callback accepted without a matching request and bound browser | Verify signed InResponseTo and corresponding anonymous flow and browser marker | saml_security.py::signed_identity; app.py::App.saml_consume | Mismatched signed correlation is rejected; a callback without the browser marker returns 403. |
| 31 | Pending request or assertion remains reusable | Atomic request claim and expiring assertion-ID replay store | app.py::App.saml_consume | Concurrent submissions return 303 and 403; exactly one authenticated session exists. |
| 32 | Federated claim trusted as a local role or link allowed for a staff account | Link a confirmed local customer only, derive authorization from the database and retain the local MFA flow | manage_saml.py::main; app.py::App.saml_consume | Administrator and duplicate links fail. Admin and unconfirmed users cannot complete SAML login. |
| 33 | Unsafe XML parsing or ambiguity about the signed assertion being used | Constrain parser settings and check one direct assertion and its verified subtree | saml_security.py::verify | The strict parser rejects a disallowed DOCTYPE and an envelope with an additional assertion. This is structural evidence. |
| 34 | Submitted browser total treated as authoritative | Derive prices and charge from SQLite at checkout | app.py::App.route_post, App.cart_rows | Treated the cart as a one-item DB-priced order, total 2499 cents. |
| 35 | Out-of-range quantities written to cart | Reject values outside the integer and stock limits | app.py::positive_int, App.route_post | Quantity 101 returns 400 and previously stored quantity remains 1. |
| 36 | Same coupon redeemable twice or detached from recipient | Database-backed usage check, recipient restriction and atomic coupon consumption | app.py::App.route_post | A valid one-time coupon works once. The second redemption returns 400. |
| 37 | Out-of-range discount stored or granted | Validate discount bounds at the authorized write boundary | app.py::App.route_post, App.must_admin | 0% and 91% each return 400; neither coupon is created. |
| 38 | Ownership enforced for details but missing on list, or vice versa | Scope both the receipt and order-history list to the authenticated owner | app.py::App.route_get; authorization.py::dac | Customer history includes only its own receipt. Another customer’s receipt returns 404. |
| 39 | Repeated confirmation charges the same checkout twice | Per-user idempotency key, shared transaction and existing receipt response | app.py::App.route_post, transaction | Matching responses are returned on retry. One paid order is stored and stock falls once. |
| 40 | Checkout consumes a cart more than once despite distinct request keys | Update order, stock, balance and cart in one SQLite transaction | app.py::App.route_post, transaction | Two requests using distinct keys produce one paid order, one debit and one stock reduction. |
| 41 | Debit, inventory, cart or coupon state changed before ability to pay is established | Check balance before mutations inside the checkout write transaction | app.py::App.route_post, transaction | Zero-credit customer receives 400. Order, coupon use, stock, balance and cart stay unchanged. |
| 42 | Concurrent purchase reads stale stock, cart or credit | Atomic SQLITE write lock and per-user idempotency key | app.py::transaction, App.route_post | Concurrent same-key responses produce one order. Distinct keys cannot charge the consumed cart twice. |
| 43 | Stock read or mutation races with a separate customer purchase | Recheck stock inside the serialized write transaction before order, balance and inventory mutation | app.py::App.route_post, transaction | Three independent last-unit races each yield one success, one HTTP 400, zero remaining stock and exactly one debit. |
| 44 | Dynamic SQL statements can be overlooked in code review | Test the local detection rule and scan the protected source tree | rules/fstring-sql.yml; scripts/scan_static.sh | Rule controls and protected-source scan completed, with no protected-source matches. |
| 45 | Security-sensitive Python patterns escape application integration tests | Run static Python checks with pinned reported tool and reviewed source inventory | scripts/scan_static.sh | Bandit produced a report for the matching source files, with zero findings. |
| 46 | Missing security headers or other anomalies in delivered responses | Browser-level header checks plus passive, isolated ZAP baseline observations | app.py::App.end_headers; scripts/scan_zap_baseline.sh | HTTP assertions pass and the ZAP report records informational categories with zero fail-class findings. |
