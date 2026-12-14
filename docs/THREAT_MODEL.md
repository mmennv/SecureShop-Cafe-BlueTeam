# Threat model

## Assets and actors

| Asset | Security objective | Adversary or failure |
|---|---|---|
| Credentials, enrollment secrets, recovery codes and session handles | Keep secret and prevent reuse | Credential guesser, copied database, shared workstation |
| Cart, order, balance, inventory and coupons | Preserve ownership, correct pricing and consistent state | Untrusted customer, concurrent submits, retry after timeout |
| Contact details, orders and audit events | Limit access to owner or authorized staff | Peer customer probing a record, abusive or compromised administrator |
| SAML trust data, flows and subject links | Admit only the configured, intended identity in a live login | Untrusted assertion, incorrect account mapping, reused assertion, compromised IdP |
| Café policy rules and audit decisions | Deny unauthorized writes and retain attribution | Wrong role, ACL conflict, contextual mismatch, incomplete logging |

## Entry points and trust boundaries

- Browser to HTTP server. Query parameters, form fields, cookies, coordinates, timing data and WebAuthn structures are untrusted. Bound parameters, HTML escaping, body limits, CSRF, explicit authorization and cryptographic checks enforce the boundaries.
- Request handler to SQLite. All application writes use bound values. SQLite is privileged and outside the browser boundary. Restrict the file, enclosing directory and backups to the operator.
- Server to mail provider. The provider receives confirmation URLs and coupons. Development mode uses a local terminal. Protect both; never submit raw terminals as evidence.
- IdP to browser to ACS. Use the pinned certificate and verify the signed assertion before identity mapping. A separate correlation cookie, RelayState, assertion ID and request ID have distinct roles.
- Browser to WebAuthn device. The app validates the RP hash, exact localhost origin, challenge, user presence and verification, then validates the signature and counter. App and browser rely on authenticator behavior.

## STRIDE and residual risk

| Threat | Controls | Residual risk |
|---|---|---|
| Spoofing | Argon2id, throttling, TOTP, passkeys, SAML certificate pinning and subject binding | IdP/operator compromise, email compromise, copied TOTP secret |
| Tampering | CSRF, owner/role policies, output encoding, transaction invariants | Operator with database write access can bypass app policy |
| Repudiation | Structured security events with actor / target IDs | Same SQLite authority can alter events. No external immutable logging was supplied. |
| Information disclosure | Owner-filtered queries, generic responses, no-store, redacted evidence | Mail outbox exposure and backups remain operational concerns |
| Denial of service | Input limits, timeout, IP/credential throttles and SQLite serialization | Global traffic capacity is limited by the teaching server and Argon2. |
| Elevation of privilege | Server-side Admin PEP, role checks, persistent subject mappings, local MFA | Administrators can change local roles. Secure their accounts and review that activity. |

A Cairo location/time denial applies to the optional passkey gate. The independent risk check also reports a denial when outside policy. Behavioral scoring logs anomalies after five samples. WebAuthn supports ES256 with none attestation and localhost only. Cross-device, physical authenticator, deployed TLS and live federated federation behavior remain separate verification.

## Residual boundaries checked in the completion audit

- The public login endpoint now limits aggregate requests by the directly observed source IP as well as by requested identity at that source. Through an HTTPS reverse proxy sharing one origin address, this ceiling can affect several users. A distributed attacker is outside the protection of this local source quota.
- Registration uses the same Argon2 work for confirmed and new-address responses. Configured SMTP is synchronous, so transport latency may still vary. The test measures body and hash-call parity rather than network timing.
- The local SAML operator supplies a binding only after verifying the provider's persistent identifier. The prompt releases the writer before waiting for input. The transaction still protects uniqueness and the local customer role.

The last-unit race was tested with two independent customer sessions on disposable stock in three rounds. Both could build a cart, but the transaction permitted exactly one paid order for the last unit per round. Expired session cookies were also checked at the account boundary. Refer to the [HTTP and final-state records](../evidence/final-quality-gate/summary.md#captured-http-results) for the limits of those local checks.
