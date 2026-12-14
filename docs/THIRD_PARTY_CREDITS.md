# Third-party sources and credits

The café foundation and prior documentation come from the supplied SecureShop Café archive. The local technical and documentation commits describe work done for this delivery. The project brief and Labs 7–9 were supplied by the user and informed the requirements.

| Dependency | Purpose and version |
|---|---|
| Python standard library | HTTP server, SQLite, cookies, XML generation, TLS SMTP, timezones and tests. |
| `argon2-cffi` | Argon2id password hashing, 25.1.0. |
| `qrcode[pil]` | Local TOTP provisioning QR code generation, 8.2. |
| `cryptography` | ES256 WebAuthn and certificate parsing, 50.0.2. |
| `signxml` and `lxml` | Optional signed XML and parsing, SignXML 5.4.0 with tested lxml 6.2.1. [SignXML documentation](https://pypi.org/project/signxml/) |
| Bandit, Semgrep and pip-audit | Dev-only scans. Versions and findings in [Lab 9 report](LAB_9_SCAN_REPORT.md). |
| OWASP ZAP | Optional passive baseline. [OWASP ZAP Baseline](https://www.zaproxy.org/docs/docker/baseline-scan/) |
| Chrome and Playwright | Optional local browser smoke checks with a virtual authenticator. |
| ReportLab | Exported the security design PDF from the accompanying report content. |

The CSS uses local system fonts as fallbacks. The project does not bundle the named Playfair Display or DM Sans font assets.

The final verifier review also used the protocol definitions for authenticator data and SAML authentication context. [W3C Web Authentication Level 3](https://www.w3.org/TR/webauthn-3/) · [OASIS SAML 2.0 Core](https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf)

The completion audit checks the six-digit SHA-1 implementation against the published RFC 6238 examples. [RFC 6238, Appendix B](https://www.rfc-editor.org/rfc/rfc6238#appendix-B)
