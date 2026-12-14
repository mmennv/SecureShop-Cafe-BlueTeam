# Secure-side security evidence

Protected unittest cases: 89 passed, 0 failed, 0 skipped. Reported suite total: 89.

Secure-side checks passed for 35 of 35 requested topics.

Current naive-side executions: 0. Historical identifiers are provenance only. A secure PASS means the cited assertions passed and does not certify a current pair.

[Machine-readable results](results.json) · [Sanitized suite log](secure-tests.txt)

| ID | Security topic | Feature / endpoint | Historical naive reference | Current secure result | Current paired result |
| --- | --- | --- | --- | --- | --- |
| 1 | SQL injection | GET / (catalogue search) | sqli-search | pass | pending |
| 2 | Cross-site scripting | POST /account; GET / (catalogue) | No historical paired record in the supplied evidence | pass | pending |
| 3 | Cross-site request forgery | POST /account | csrf-profile | pass | pending |
| 4 | Insecure direct object reference | GET /order/{id} | idor-order | pass | pending |
| 5 | Broken access control | GET /admin; POST /admin/authorization | admin-no-role | pass | pending |
| 6 | Privilege escalation | POST /account; GET /admin | No historical paired record in the supplied evidence | pass | pending |
| 7 | Security misconfiguration | GET /login; static resources and errors | No historical paired record in the supplied evidence | pass | pending |
| 8 | Password storage and hashing | POST /register; POST /login | No historical paired record in the supplied evidence | pass | pending |
| 9 | Brute-force login protection | POST /login | No historical paired record in the supplied evidence | pass | pending |
| 10 | Session fixation and management | POST /login; POST /logout; GET /account | session-token | pass | pending |
| 11 | MFA and TOTP replay | POST /mfa | No historical paired record in the supplied evidence | pass | pending |
| 12 | MFA lockout | POST /mfa | No historical paired record in the supplied evidence | pass | pending |
| 13 | Recovery code reuse | POST /mfa; POST /mfa/recovery | No historical paired record in the supplied evidence | pass | pending |
| 14 | WebAuthn challenge replay | POST /passkey/auth/finish | No historical paired record in the supplied evidence | pass | pending |
| 15 | DAC | GET /order/{id}; educational café records | No historical paired record in the supplied evidence | pass | pending |
| 16 | MAC | Lab 7 restricted sharing and record writes | No historical paired record in the supplied evidence | pass | pending |
| 17 | RBAC | Admin and Lab 7 approval | No historical paired record in the supplied evidence | pass | pending |
| 18 | ABAC | Lab 7 recipe read | No historical paired record in the supplied evidence | pass | pending |
| 19 | PBAC | POST /admin/authorization; Admin routes | No historical paired record in the supplied evidence | pass | pending |
| 20 | ReBAC | Lab 7 training guide | No historical paired record in the supplied evidence | pass | pending |
| 21 | Deny-overrides and fail-closed decisions | Lab 7 combined decisions | No historical paired record in the supplied evidence | pass | pending |
| 22 | SAML missing or invalid XML signature | POST /saml/acs (verifier) | No historical paired record in the supplied evidence | pass | pending |
| 23 | SAML issuer or audience mismatch | POST /saml/acs (verifier) | No historical paired record in the supplied evidence | pass | pending |
| 24 | SAML expired assertion | POST /saml/acs (verifier) | No historical paired record in the supplied evidence | pass | pending |
| 25 | SAML InResponseTo mismatch | POST /saml/acs | No historical paired record in the supplied evidence | pass | pending |
| 26 | SAML response replay | POST /saml/acs | No historical paired record in the supplied evidence | pass | pending |
| 27 | Unauthorized SAML Admin mapping | SAML account link and POST /saml/acs | No historical paired record in the supplied evidence | pass | pending |
| 28 | Price tampering | POST /cart/add; POST /checkout | price-tampering | pass | pending |
| 29 | Invalid cart quantity | POST /cart/update | negative-qty | pass | pending |
| 30 | Coupon reuse | POST /checkout | coupon-reuse | pass | pending |
| 31 | Discount manipulation | POST /admin/coupon | No historical paired record in the supplied evidence | pass | pending |
| 32 | Checkout replay and double charging | POST /checkout | checkout-replay | pass | pending |
| 33 | Insufficient store credit | POST /checkout with available coupon | No historical paired record in the supplied evidence | pass | pending |
| 34 | Concurrent checkout and race conditions | POST /checkout across two requests | No historical paired record in the supplied evidence | pass | pending |
| 35 | Unauthorized order access | GET /orders; GET /order/{id} | idor-order | pass | pending |

## Captured HTTP results

| Topic IDs | Method and endpoint | Fixture input | Expected HTTP | Observed HTTP | Redirect handling | Verified state |
| --- | --- | --- | --- | --- | --- | --- |
| 9 | POST /login | invalid fixture credential below its quota | 401 | 401 | Follow enabled | Eight requests: five 401, three 429, and five recorded attempts. |
| 9 | POST /login | same fixture credential after quota | 429 | 429 | Follow enabled | Eight requests: five 401, three 429, and five recorded attempts. |
| 32 | POST /checkout | first fixture checkout request | 200 | 200 | Follow enabled | The same receipt was returned; one order, charge and stock change persisted. |
| 32 | POST /checkout | legitimate retry of the same fixture checkout | 200 | 200 | Follow enabled | The same receipt was returned; one order, charge and stock change persisted. |
| 30 | POST /checkout | first eligible coupon redemption | 200 | 200 | Follow enabled | The second redemption was declined as already used. |
| 30 | POST /checkout | same fixture coupon a second time | 400 | 400 | Follow enabled | The second redemption was declined as already used. |
| 11 | POST /mfa | valid factor for the pending fixture | 200 | 200 | Follow enabled | The first factor completion reached only its own account. |
| 11 | POST /mfa | previously accepted fixture time step | 401 | 401 | Follow enabled | The first factor completion reached only its own account. |
| 12 | POST /mfa | first invalid fixture factor | 401 | 401 | Follow enabled | Five initial failures and active lock remained across request-log cleanup. |
| 12 | POST /mfa | invalid fixture factor after lockout | 429 | 429 | Follow enabled | Five initial failures and active lock remained across request-log cleanup. |
| 28 | POST /checkout | fixture with a conflicting submitted total of one cent | 200 | 200 | Follow enabled | The persisted charge was 2499 cents, from catalogue pricing. |
| 1 | GET / | existing structured-looking search fixture | 200 | 200 | Follow enabled | The search did not broaden to include the Spanish Latte fixture. |
| 2 | GET /account | saved markup-like fixture shown in account view | 200 | 200 | Follow enabled | Profile data was escaped and Content-Security-Policy was present. |
| 26 | POST /saml/acs | accepted signed fixture callback | 303 | 303 | Original response | Exactly one authenticated fixture session was stored. |
| 26 | POST /saml/acs | duplicate delivery of the same fixture callback | 403 | 403 | Original response | Exactly one authenticated fixture session was stored. |
| 31 | POST /admin/coupon | discount percentage 0 | 400 | 400 | Follow enabled | No out-of-range coupon row was created. |
| 31 | POST /admin/coupon | discount percentage 91 | 400 | 400 | Follow enabled | No out-of-range coupon row was created. |
| 4, 35 | GET /orders | second customer order history | 200 | 200 | Follow enabled | History contains exactly the active customer receipt. |
| 4, 35 | GET /order/{fixture-id} | receipt belongs to the first customer | 404 | 404 | Follow enabled | History contains exactly the active customer receipt. |
| 5, 6 | POST /account | valid display name with unsupported role and balance fields | 200 | 200 | Follow enabled | Only the display name changed. Customer role and 10,000-cent balance stayed unchanged. |
| 5, 6 | GET /admin | same customer session after profile save | 403 | 403 | Follow enabled | Only the display name changed. Customer role and 10,000-cent balance stayed unchanged. |
| 30, 33 | POST /checkout | one item and a valid 10% coupon with zero available cents | 400 | 400 | Follow enabled | Zero orders and coupon uses; stock, balance and cart quantity unchanged. |
| 3 | POST /account | display name update without a form token | 403 | 403 | Follow enabled | The existing profile display name stayed unchanged. |
| 29 | POST /cart/update | set quantity to 101 | 400 | 400 | Follow enabled | The existing cart quantity remained 1. |

## Defenses exercised by mapped assertions

| ID | Cause | Implemented defense | Code reference | Assertion exercised |
| --- | --- | --- | --- | --- |
| 1 | Input treated as SQL syntax | Bound query parameters and literal search matching | app.py::route_get | Search input remains literal and does not broaden results. |
| 2 | Profile or search data allowed to form executable HTML or uncontrolled attributes | HTML encoding, fixed catalogue categories and a restrictive CSP | app.py::escape, App.route_get, App.end_headers | Markup-like profile text is encoded. The selected catalogue category stays within the allowlist. |
| 3 | Cookie presence alone accepted as write intent | Per-session token compared before protected writes | app.py::App.parse_post | Removing the form token produces 403 and leaves the stored profile unchanged. |
| 4 | Order ID looked up outside its customer scope | Owner-filtered SQL and a separate ownership policy | app.py::App.route_get; authorization.py::dac | Other-customer receipt returns 404. Unrelated order IDs stay out of active history. |
| 5 | Staff access decided only by navigation or an unverified role | Backend Admin and policy guards | app.py::App.must_admin; authorization.py::policy_decision_point | The customer receives 403 at staff routes. Allowed staff actions are audited. |
| 6 | Customer profile parameters allowed to mutate roles and balances | Account update writes the display name only. Admin endpoints check the local role. | app.py::App.route_post, App.must_admin | Display name updates. Customer role and existing balance persist. Admin remains 403. |
| 7 | Response omissions or parser differences weaken browser protections | Shared security headers, constrained permissions and no-store response handling | app.py::App.end_headers, App.parse_form | Header and malformed-form assertions pass. Passive scan results are separate. |
| 8 | Plaintext or fast digest retained instead of a password hash | Argon2id with per-record salts and dedicated password verifier | auth_security.py::hash_password, verify_password | Fixture database holds Argon2id data. Registration performs one password hash for either branch. |
| 9 | No source/identity budgets before expensive verification | Atomic IP and IP/identity reservations before the verifier | app.py::reserve_attempt, ip_budget, App.route_post | At the source quota the route returns 429 without a verifier call. The concurrent credential budget is also enforced. |
| 10 | Retained session token or permissive browser cookie behavior | Random hashed sessions, cookie flags, token rotation and invalidation | app.py::App.get_session, App.rotate_session, App.session_cookie | Both prior session rows are removed during rotation. Signed-out account access returns 401. |
| 11 | Factor not tied to the pending identity or timestep | Pending local identity, monotonic timestep and atomic completion | auth_security.py::totp_at; app.py::verify_mfa_code, App.route_post | Published time vectors agree. A previously used verification code returns 401. |
| 12 | Failure state cleared before the lock expires | Persistent per-account throttle and transactionally enforced lock | app.py::record_mfa_failure, mfa_lock_seconds, App.route_post | Five invalid factors return 401 and the next attempt returns 429 after older attempt data expires. |
| 13 | Reusable or unrevoked recovery code | Hashed codes consumed once and entire old code set revoked upon regeneration | app.py::verify_mfa_code, issue_recovery_codes | Reused and replaced codes are rejected. Another unused fixture code still works. |
| 14 | Retained challenge or independent sessions created by a retry | Atomically claim the stored challenge once and verify the signed assertion | app.py::App.claim_passkey_challenge; passkey_security.py::verify_assertion | The concurrent assertion test completes exactly one valid session per round. Wrong purpose or challenge rejects. |
| 15 | Unscoped ownership and reader grants | Check the local owner or recorded read grant | authorization.py::dac | Owner receipt is permitted. A peer or staff user has no access solely because of their role. |
| 16 | Grant given despite clearance or label | Required clearance and classification alignment checked regardless of a permissive DAC rule | authorization.py::mac; authorization_demo.py::SCENARIOS | Restricted external sharing and write-down are denied by MAC. |
| 17 | Any role can perform staff or conflicting work | Role permission inheritance and authorship separation | authorization.py::permissions, rbac; app.py::App.must_admin | Admin-only operations remain role-gated. Own approval is denied. |
| 18 | Work-context attributes ignored | Check department and on-duty context | authorization.py::abac | An off-duty recipient with record access is denied. |
| 19 | No central check for a staff policy decision | Central policy evaluation with explicit route enforcement | authorization.py::policy_decision_point; app.py::App.must_admin | An authorized share changes grant state. A denied share does not; regular customers cannot reach the lab. |
| 20 | Missing team and folder relationship check | Require a viewer relationship through membership and resource parent | authorization.py::rebac | Team member can read the guide, user outside the relationship cannot. |
| 21 | Allow wins a conflict or abstention is interpreted as a permit | Explicit deny takes precedence and positive authorization is required | authorization.py::combine, permits | Conflicting and absent grants deny; a relevant allow with no deny can succeed. |
| 22 | Unsigned or wrongly signed identity trusted | Pinned IdP signing certificate and unique verified signed assertion | saml_security.py::verify | Missing signature, a wrong signing key and an expired pinned certificate are rejected. |
| 23 | Signed identity accepted for a different IdP or service provider | Match exact issuer and audience, recipient and destination | saml_security.py::verify, signed_identity | Local signed fixtures with the wrong issuer, audience, recipient or destination are rejected. |
| 24 | Time constraints missing or skipped | Validate signed assertion, bearer and optional session expiry before login | saml_security.py::signed_identity | Expired assertions and invalid or expired session-end fields reject. |
| 25 | Callback accepted without a matching request and bound browser | Verify signed InResponseTo and corresponding anonymous flow and browser marker | saml_security.py::signed_identity; app.py::App.saml_consume | Mismatched signed correlation is rejected; a callback without the browser marker returns 403. |
| 26 | Pending request or assertion remains reusable | Atomic request claim and expiring assertion-ID replay store | app.py::App.saml_consume | Concurrent submissions return 303 and 403; exactly one authenticated session exists. |
| 27 | Federated claim trusted as a local role or link allowed for a staff account | Link a confirmed local customer only, derive authorization from the database and retain the local MFA flow | manage_saml.py::main; app.py::App.saml_consume | Administrator and duplicate links fail. Admin and unconfirmed users cannot complete SAML login. |
| 28 | Submitted browser total treated as authoritative | Derive prices and charge from SQLite at checkout | app.py::App.route_post, App.cart_rows | Treated the cart as a one-item DB-priced order, total 2499 cents. |
| 29 | Out-of-range quantities written to cart | Reject values outside the integer and stock limits | app.py::positive_int, App.route_post | Quantity 101 returns 400 and previously stored quantity remains 1. |
| 30 | Same coupon redeemable twice or detached from recipient | Database-backed usage check, recipient restriction and atomic coupon consumption | app.py::App.route_post | A valid one-time coupon works once. The second redemption returns 400. |
| 31 | Out-of-range discount stored or granted | Validate discount bounds at the authorized write boundary | app.py::App.route_post, App.must_admin | 0% and 91% each return 400; neither coupon is created. |
| 32 | Repeated confirmation charges the same checkout twice | Per-user idempotency key, shared transaction and existing receipt response | app.py::App.route_post, transaction | Matching responses are returned on retry. One paid order is stored and stock falls once. |
| 33 | Debit, inventory, cart or coupon state changed before ability to pay is established | Check balance before mutations inside the checkout write transaction | app.py::App.route_post, transaction | Zero-credit customer receives 400. Order, coupon use, stock, balance and cart stay unchanged. |
| 34 | Concurrent purchase reads stale stock, cart or credit | Atomic SQLITE write lock and per-user idempotency key | app.py::transaction, App.route_post | Concurrent same-key responses produce one order. Distinct keys cannot charge the consumed cart twice. |
| 35 | Ownership enforced for details but missing on list, or vice versa | Scope both the receipt and order-history list to the authenticated owner | app.py::App.route_get; authorization.py::dac | Customer history includes only its own receipt. Another customer’s receipt returns 404. |
