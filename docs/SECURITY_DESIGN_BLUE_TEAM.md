# SecureShop Café
## Blue Team security design report

CET431 Software Security · Fall 2026 · Phase 1 and Phase 2

### 01 | System and scope

SecureShop Café is a virtual café store. A customer confirms a new account, browses a SQLite catalogue, updates a session cart, and pays for an order using a store-credit balance. The application saves item names and prices on the receipt so that later catalogue edits do not rewrite purchase history. A public newsletter issues a recipient-bound coupon. Staff can manage customer roles and credits, inventory, discounts and security events.

This report covers the supplied project specification and Labs 7–9. It treats account management, Admin operations, the public catalogue, recovery tools, and SAML as security boundaries. The course requires protection across the site, including operations that look routine in the UI. Every bound record and risky state transition needs its own server decision.

**Verified release evidence.** The team can reproduce the tests with a disposable SQLite instance. Source inspection, signed SAML fixtures, loopback browser checks and scanners answer different questions. Reports use the measured status of each check. The final matrix pairs each concern with the responsible implementation and its evidence.

**Course records.** The supplied archive represents the historical baseline. The initial results and supplied remediation notes are treated as historical material. No instructor feedback, red-team submission, roster or original per-member Git history was accessible from that archive.

### 02 | Architecture and data flow

**Browser → Python HTTP server → SQLite.** The browser receives server-rendered HTML, CSS and a self-hosted script. That script captures coarse keystroke gaps and starts login-related WebAuthn ceremonies. A threaded Python handler parses input, looks up the session, applies route policy and commits data. Separate request handlers can run concurrently, so the database enforces consistency when writes interact.

Persistent tables include users, pending registrations, sessions, authenticator setup, recovery codes, behaviour and passkey records, catalogue, stock, newsletters, coupons, carts, orders and audit events. Cart lines reference the current session. Order-item snapshots use prices from the transaction. New SAML flows reference the anonymous session and have separate assertion-replay and identity-link state. The Lab 7 grant table is scoped to the administrator’s lab workspace.

HTML, JSON, redirects and static resources use common response headers. Write requests accept bounded URL-encoded form data, reject ambiguous framing and duplicate fields, and require a valid CSRF value. SAML’s assertion consumer is a protocol-specific POST endpoint with its own browser and signed message binding. The catalogue remains public, while personal and staff views require local authentication and authorization.

The shop sends mailbox confirmation and newsletter messages through a TLS-verified SMTP connection when configured. In development it uses a local outbox. SAML is optional. The app can run on loopback without Docker, an external IdP or a framework server. Docker is used only for the optional passive scan.

### 03 | Assets, threat actors and trust boundaries

**Assets.** User identities, Argon2id credentials, TOTP enrollment secrets, unused recovery codes, passkey public keys, and live sessions govern access. Catalogue stock, the customer balance, discounts and paid order totals govern financial integrity. Audit events and role changes support accountability. IdP certification and persistent subject mappings govern federation trust.

**Actors.** An unauthenticated visitor can supply fields and request paths. A customer can manipulate what the browser sends and may try to view other users’ receipts or spend the same credit twice. A compromised administrator can make valid but damaging changes unless operators protect the account and review activity. An untrusted IdP or misconfigured provider can return an assertion with the wrong issuer, audience or account identity. Network and tool outages can interrupt delivery and trigger retries.

**Trust breaks at the browser.** Coordinates and typing intervals are client measurements. Form totals, record IDs, user attributes, and claimed roles receive no authorization weight without server checks. WebAuthn challenge and signature processing turn the authenticator’s assertion into a verified claim for the registered key and relying party.

**Trust breaks at the server database and provider edges.** SQLite and its backups require operator-controlled file permissions. SMTP delivery exposes credential-bearing messages to the mail provider. An IdP certificate is accepted only after the operator establishes its provenance and pins it. The browser carries SAML messages, while the app independently verifies the signing key, signed fields and original flow.

### 04 | Local identity and credential controls

Passwords are hashed with Argon2id. Login performs the same credential verification path for unknown addresses using a dummy hash. The user gets a generic rejected login. Per-source and per-identifier rate slots are reserved before expensive verification. Registration performs equivalent Argon2 work for existing and new addresses before opening the SQLite writer transaction. It creates an expiring pending record and promotes it atomically after mailbox confirmation. Synchronous SMTP delivery can still differ in duration. Legacy unconfirmed account state is preserved during promotion.

The browser session cookie uses a random opaque token. The database stores its hash. Session creation and login transitions generate fresh session and CSRF values. HTTP loopback uses HttpOnly and SameSite. Deployments behind HTTPS can enable Secure cookies and HSTS. Logout invalidates the café session. Admin role changes require fresh authentication for the affected account.

Enrolled accounts complete TOTP or a one-use recovery code in a short-lived pending session. Successful TOTP must advance the previous step. Repeated failures trip a rate lock. Recovery codes are individually hashed and consumed transactionally. New values use 96 bits of randomness, while existing unused legacy codes stay compatible.

Passkeys use ES256, one-time challenges, exact localhost RP and origin, and authenticator user-presence and user-verification flags. Credential IDs belong to the local user. The server verifies the ECDSA signature and applies a monotonic counter check when the authenticator provides a nonzero counter. The localhost profile requires authenticator flags and extension structure to match their declared data and verifies an empty statement for none attestation. Real browser verification used a Chrome virtual authenticator. The physical-device and Safari matrix is still open.

### 05 | Authorization and commerce

**Authorization.** An HTTP policy-enforcement point protects Admin functions and the audit log. The role policy evaluates the current local account. Order reads combine prepared, owner-scoped SQL with an explicit ownership decision. Admin has customer permissions for its own resources and management permission for staff functions.

Lab 7 provides DAC ownership and reader grants, MAC labels and clearance, RBAC inheritance and approval separation, ABAC work context, centralized PBAC decisions, and ReBAC membership across a team and its parent folder. A denial overrides grants. A request with no grant fails closed. The demonstration’s sharing buttons persist actual authorized reader grants for isolated café fixtures. The write, approval and relationship cards evaluate the relevant example rules.

**Commerce.** The product row, active status and cart quantity determine the nominal total. The app validates constraints again inside checkout. It writes the order snapshot, stock changes, coupon tracking and balance debit as one SQLite transaction. On retry, an existing order keyed by the same user and idempotency token yields the earlier receipt. Discounts are bounded by the stored percentage. A newsletter coupon verifies subscriber identity and single-use status against the authenticated customer.

**Example evidence.** Customer access to Admin is rejected. A peer’s receipt lookup returns 404. A lower-clearance supplier-record share saves no grant. The cart test checks that declined checkout preserves stock, the cart and the absence of an order. Chrome verifies a checkout and visible receipt in the café UI.

### 06 | Federation and contextual signals

SAML starts with an ordinary CSRF-protected form. The service provider generates an AuthnRequest ID, independent RelayState value and a short-lived correlation cookie. A cross-site callback requires the dedicated cookie and original login state. The service provider signs in a user only after a verified assertion from the configured IdP passes exact issuer, audience, recipient, response binding and time checks. The serializer creates SP-owned metadata and requests. The incoming parser disables entity resolution and network access.

Verification pins the configured IdP’s public certificate. An accepted response contains one directly signed assertion. SignXML validates the signature and referenced element. Application code reads the identity from the verified result and matches the signed bearer data to the corresponding request. The verified authentication statement must include a declared authentication context and any present federation session expiry must be valid. SQLite claims the request and records the assertion ID before session rotation. Local persistent NameID mapping is operator-managed and restricted to confirmed customers. The interactive link prompt runs before acquiring the SQLite writer lock. Enrolled local MFA and any enabled passkey risk gate remain part of the login flow.

Typing profiles have five training samples. Bounded feature extraction keeps aggregate speeds and gaps. Anomalies are logged. Location uses a Haversine distance against the configured café radius and server-side Cairo hours. Enforcement is off by default and applies to users with an enrolled passkey when enabled. A browser report of café location is forgeable and only supports a contextual policy decision.

### 07 | Verification, scanning and release evidence

The baseline used an isolated SQLite database and ran 48 tests. Forty-seven passed and the concurrent passkey case raised a connection reset. The supplied Final 2 archive was extracted and independently passed all 76 tests. The Security Evidence archive independently reproduced all 89 tests. The 94-case audit covers session expiry, Origin and RP validation and last-unit stock. All 46 protected checks passed. Two offline baseline comparisons ran against real registration and login responses. They measured whether the stored record exposed the supplied value and whether the login response included six security headers. The strict paired gate returned exit 2 because 44 pairs remain unverified. The updated fixture uses the app’s listen queue and verifies exactly one successful completion per round. The security suite also addresses missing CSRF values, role and receipt isolation, invalid quantities, protected checkout, newsletter eligibility, local factors and offline signed SAML. Source scanning checks code patterns. It supplements rather than replaces secure-path validation in the application.

Lab 9 uses Bandit for Python security idioms and one Semgrep SQL interpolation rule with positive and bound-parameter controls. The optional passive ZAP script runs a café service in a loopback-only Docker network namespace, starts with a new transient database, and emits machine-readable and human-readable output. The passive rescan completed with three informational alerts, zero fail-class findings, and no crawler-start warning. The separate scanner report explains those alerts. Dependency audit and browser evidence have independent run records.

The coverage appendix summarizes every reviewed row. The editable matrix carries specific test names, evidence references and independent naive-side status. Historical comparison records were reviewed without replaying the vulnerable service. The instructor can cross-reference its rows against the project’s test and evidence directories. The test results summarize run provenance without exposing operational secrets. Reports use source-confirmed findings for code review and executed evidence for verification. The physical authenticator, live SMTP and live federation checks remain manual.

### 08 | Residual risks and course handoff

The design provides a local teaching build. Large untrusted traffic can challenge a threaded educational server even with request bounds, socket timeouts and per-identifier rate limits. Browser-provided coordinates remain spoofable and typing stability can vary for legitimate users. The optional risk gate should be demonstrated with its intended configuration and test location.

SQLite is the authority for orders, identity bindings and local audit integrity. Restrict the database, backups and operational logs. Use a real HTTPS terminating proxy for a cross-site IdP and secure cookies. The dev outbox is suitable for disposable records. Use a controlled e-mail account to verify actual delivery. If federated identity must be disabled, remove its mapping and end existing app and IdP sessions according to the deployment’s incident process.

The source ZIP had no Git history. The upgraded copy has new local commits and a Blue Team external verification handoff. Independent Red Team work is outside the assessed scope. The course requires paired evidence per topic and a live team demonstration. This package supplies automated secure-side tests, a professional design record and a timed explanation. Earlier course topics, historical feedback, student contributions, any publication, and physical-device or live external integration results require their own evidence.

**Source notes.** CET431 Fall 2026 project brief §§1–8 and Labs 7–9 were supplied by the user. SignXML, OWASP ZAP and dependency references are listed in the project’s third-party credits.

### Appendix | Coverage matrix

The full editable [Security Coverage Matrix](SECURITY_COVERAGE.md) is included as the PDF appendix.
