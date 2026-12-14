# Manual browser checklist

Use a fresh demo database at [localhost:8001](http://localhost:8001) and real browser profiles controlled by the team. Keep account secrets and authenticator QR codes out of screenshots. Mark each item with date, browser/version, OS and result.

| Check | Steps and expected result | Current evidence |
|---|---|---|
| Desktop UI | Browse, filter and open a product. Complete register → confirmation → login → cart → checkout → receipt. | Chrome automated browser PASS. |
| Mobile and keyboard | Repeat at a narrow viewport and on a physical phone. Tab through navigation, labels, errors and forms. Confirm focus and scroll are visible. | 390px Chrome smoke PASS for menu/login. Physical devices, full keyboard, VoiceOver and Safari REQUIRED. |
| MFA | Enable TOTP with a test authenticator, sign out, then sign in. Use one recovery code once and confirm re-entry requires a valid factor. | Python HTTP PASS. Live-device TOTP/QR REQUIRED. |
| Passkey origin | From the exact localhost origin, enroll with a physical platform authenticator or USB key and allow local user verification. Reload and see credential count. Verify sign-in. | Chrome virtual CTAP2 authenticator PASS at localhost:8001. Touch ID, physical key and Safari REQUIRED. |
| Browser-denied permission | Deny location or cancel the passkey prompt. Ensure the app displays a helpful status and stays at the appropriate step. For the positive result choose Cairo coordinates and 08:00–21:59 Cairo time. | HTTP boundary and cryptographic denials PASS. Browser permission/cancel manual REQUIRED. |
| SAML and logout | Run with the configured HTTPS IdP. Confirm SP-init and local customer mapping, enrolled MFA/passkey continuation, local sign-out and failure when disabling the browser correlation cookie. | The signed offline ACS flow passed locally. Live IdP, cross-site cookies and real TLS REQUIRED. |
| SMTP | Use a controlled mailbox to receive a confirmation and newsletter coupon. Confirm the coupon only works on the confirmed recipient account. | Local outbox plus mock TLS and HTTP eligibility PASS. Live inbox REQUIRED. |
| Admin and audit | Sign in as admin, open the authorization lab, apply the allowed share and check its audit event. Sign in as a customer and verify the Admin entry returns 403. | Chrome and HTTP PASS. |

## Physical passkeys and browsers

- **Apple Passwords / Touch ID:** In macOS System Settings, confirm the intended Apple Passwords account and Touch ID are available. In Safari, visit exactly `http://localhost:8001`. Enroll using a disposable customer, verify via Touch ID or the Passwords prompt, reload to see the credential count, then sign out and complete the passkey flow if the optional risk gate is enabled. Record the browser, OS and observed result. Never export the credential.
- **Physical security key:** Attach an authorized FIDO2 key. Complete enrollment with PIN or biometric verification where requested, then sign in. Cancel once and confirm the app stays at the correct step. A touch-only key that cannot complete user verification should be rejected by this profile.
- **Safari on desktop:** Exercise registration, catalogue, cart, logout, prompt cancellation and local passkey verification. Verify keyboard focus and readable labels. Use the same exact RP/test origin as Chrome.
- **Mobile browsers:** The phone's localhost refers to the phone. To verify the complete passkey flow use a controlled on-device setup that serves exactly the expected localhost RP/origin. If that setup is unavailable, use an approved HTTPS test deployment for the responsive shopping flow and keep mobile passkeys marked pending. Document the OS and browser and whether native autofill is available.

The latest automated Chrome run used a virtual authenticator. Each physical-device item is **PENDING HUMAN TEST**.

The completion release repeated the automated Chrome walkthrough and recorded six passing cases. Native Safari, physical passkeys and real mobile devices are still pending. [Latest browser output](../evidence/completion/browser.txt) · [External verification handoff](EXTERNAL_VERIFICATION_HANDOFF.md)
