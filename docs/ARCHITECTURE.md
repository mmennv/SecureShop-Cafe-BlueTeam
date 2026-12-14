# SecureShop Café architecture

```mermaid
flowchart LR
    B[Browser] -->|HTML, forms, CSRF, JSON| H[Python threaded HTTP server]
    H --> P[Authentication and authorization]
    H --> C[Catalogue, cart, checkout and admin]
    P --> D[(SQLite)]
    C --> D
    H -->|Confirmation and newsletter coupon| M[Dev outbox or TLS SMTP]
    B -->|Optional SAML redirect and signed POST| I[Trusted IdP]
    I -->|Assertion via browser to ACS| H
```

| Component | Responsibility |
|---|---|
| `app.py`, `security.js` | HTTP routes, template rendering, cookies, CSRF and commerce. Timing and passkey ceremonies start in the browser and are checked on the server. |
| `auth_security.py`, `blue_security.py`, `passkey_security.py` | Argon2id, TOTP, recovery, behavioral signals, Haversine and Cairo time, bounded ES256 WebAuthn. |
| `authorization.py`, `authorization_demo.py` | Policy decisions for Admin and order ownership. Admin-only decisions and per-admin ACLs for synthetic Lab 7 records. |
| `saml_security.py`, `manage_saml.py` | Optional SP metadata, request creation, pinned signature checks, signed claim validation and local persistent NameID enrollment. |
| SQLite | Users, pending registrations, sessions, MFA, products, carts, newsletter/coupons, orders, WebAuthn, audit events and SAML state. |

An anonymous session starts with a random opaque cookie and a separately generated CSRF token. The database stores the cookie hash. Password and federated login enter the same local MFA and optional passkey flow. An order lookup scopes the SQL query to its customer and checks the authorization decision. Checkout locks the writer with `BEGIN IMMEDIATE`, calculates cents from catalogue rows and commits the receipt, debit, discount, inventory and cart changes together.

The trusted IdP certificate is configured by a local operator. SAML assertion fields come from a verified assertion. Authentication binds to an existing confirmed local customer. Browser coordinates and timing samples are untrusted risk inputs. For detailed residual risks see the [threat model](THREAT_MODEL.md).
