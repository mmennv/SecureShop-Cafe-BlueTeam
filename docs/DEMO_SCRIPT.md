# 12-minute SecureShop Café demo

| Time | Show and explain |
|---|---|
| 0:00–1:00 | Draw browser → threaded Python handler → SQLite. Point out the separate mail and optional IdP trust boundaries. |
| 1:00–2:30 | Register and confirm a new disposable account. Explain Argon2id, the pending record, per-session CSRF and log privacy. Keep the outbox token off-screen. |
| 2:30–4:00 | Show the MFA enrollment page using a test account. Explain the pending session and single-use recovery codes. Use an already configured authenticator if time is limited. |
| 4:00–5:30 | Demonstrate passkey registration or show the actual Chrome virtual-authenticator result. Use `localhost:8001` and explain the RP, signature, challenge, UV and optional Cairo policy. |
| 5:30–7:00 | Browse a product, update its quantity, choose a coupon and pay with store credit. Show the receipt and history. Describe idempotency, authoritative server-side prices and why all transaction mutations use one lock. |
| 7:00–8:30 | Use Admin to show the Lab 7 recipe share and a denied supplier-record share. Explain why MAC can veto DAC, which permission the real Admin page checks, and where an accepted share is recorded. |
| 8:30–9:30 | Show SAML only when the configured IdP is working. Otherwise show SP metadata and the executed signed-fixture evidence. Explain persistent NameID, session binding and why the IdP does not set Admin privileges. |
| 9:30–11:00 | Open the Lab 9 report and identify the static rule, scan findings, any passive ZAP alerts and the boundary of the checks. Show test totals, audit entries and remediation evidence. |
| 11:00–12:00 | Identify remaining external checks and invite team Q&A. |

## Likely Q&A

**Why does checkout use both transactions and idempotency?** The transaction keeps credit, stock, coupon use and order state consistent. The idempotency key returns the receipt on a retry even after the original transaction committed.

**Why does Admin still get a 404 for a customer receipt?** Order ownership remains an explicit policy. The query selects the authenticated owner's row and the policy grants owner access.

**What does `NOT_APPLICABLE` mean?** That policy does not govern the action. A final grant requires a relevant allow and zero relevant denials.

**Could a signed SAML assertion make a user an Admin?** The app uses the pinned signature to establish the federated identity. It uses an explicit persistent subject binding to an existing confirmed customer and local account policy for access.

**What if a newsletter coupon leaks?** It is tied to the confirmed subscriber address and accepted only once for that account. General Admin-issued coupons are public per-account offers.

**Is geolocation a second factor?** Browser location is a policy input that can be manipulated. WebAuthn proves possession and local user verification. Cairo time is evaluated on the server.

**What does a zero-finding static scan prove?** The tool did not report a finding under the rules reviewed. Authorization and checkout invariants have direct tests because static scanners cannot validate those policies by themselves.

**Why does login have two rate limits?** Each source has a total budget before Argon2, and each source/identity pair has a smaller budget to contain repeated guesses. The test fills the source fixture quota and observes HTTP 429 with no password verification. Shared proxies can aggregate clients, so note this operational limit during Q&A.

**What does the paired gate cover?** The strict command exited 0 after 46 paired comparisons. Show the recorded baselines, matched protected checks and scope limitations. The 31 newly added models measure specific properties with inert data and the protected application exercises those properties independently. Independent Red Team work is outside this Blue Team demonstration's status. [Paired-status report](FINAL_PAIRED_EVIDENCE_REPORT.md)
