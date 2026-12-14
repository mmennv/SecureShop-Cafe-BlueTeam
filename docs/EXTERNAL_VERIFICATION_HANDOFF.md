# External and human-only verification handoff

This handoff covers Blue Team dependencies only. Independent Red Team testing and its report are outside this task; they are not assigned to the Blue Team owner or counted against this gate. If an authentic finding is supplied later, the Blue Team handles verified remediation. Use team-controlled environments, disposable accounts and redacted evidence.

| Open activity and status | Responsible party | Steps | Expected outcome | Required evidence |
|---|---|---|---|---|
| Current naive/secure comparison for every topic · PENDING | Course team with instructor | Use the course's approved evidence format. Use the [coverage matrix](SECURITY_COVERAGE.md) to identify unresolved paired rows and confirm what historical evidence can be credited. Keep course demonstrations separate from the released café. | Accepted paired evidence for each applicable topic or instructor-documented scope. | Paired results tied to versions and topic, clear distinction between concept/protected HTTP/browser/scan evidence, and lab signoff. |
| Live SAML · PENDING LIVE IDP TEST | Team IdP administrator and Blue Team verifier | Follow the [macOS SAML steps](LAB_8_SAML_GUIDE.md#macos-live-idp-test) on an approved TLS hostname. Link a confirmed customer, run browser SSO with enrolled MFA, verify role and local logout, and check audit. | Configured IdP creates only the linked customer session with local factor policy enforced. | Provider and browser versions, timestamps, sanitized outcome and audit event categories. No signed messages or correlation cookies. |
| Live SMTP · PENDING | Blue Team mailbox owner | Run the [fresh demo setup](../README.md#run-on-macos). Set an authorized relay host, port, account and app password via your terminal environment, with verified TLS. Register an address you control and confirm it through the delivered link. Subscribe using that confirmed address and redeem the delivered newsletter coupon once. | Both emails arrive. Confirmation works once and only the confirmed recipient redeems the newsletter coupon. | Relay hostname, timestamp, redacted delivery receipt, resulting account/checkout statuses. |
| Physical passkey and native key manager · PENDING | Blue Team member with a hardware key or Apple Passwords / Touch ID | Follow the [physical-device steps](MANUAL_BROWSER_CHECKLIST.md#physical-passkeys-and-browsers), use the exact supported RP origin and a disposable account, register, sign out, verify sign-in and test prompt cancellation. | Native verification and signed assertions work for the supported hardware. Cancellation leaves the account protected. | Device/OS/browser, ceremony outcome and anonymized status. No credential export. |
| Safari and physical mobile · PENDING | Team members using supported devices | Run the [browser checklist](MANUAL_BROWSER_CHECKLIST.md). Check item forms, keyboard/focus, registration/profile, cart checkout, account logout and permission prompts. Use the supported localhost origin for passkeys or record that mobile WebAuthn is pending. | Verified use on named devices with known limits on origin and policy. | Browser/OS versions, device viewport, screenshots with account information removed and a pass/fail list. |
| Phase 1 instructor feedback and earlier course coverage list · UNAVAILABLE | Instructor and course team | Request the original feedback and full list of covered topics. Compare feedback and new topic names against this project’s [requirement map](FULL_PROJECT_GAP_ANALYSIS.md) and update affected requirements. | Traceable response to actual instructor comments and verified course completeness. | Instructor-provided notes/version and matching revision or test references. |
| Individual contribution history and graded demo · PENDING | Each contributor, submission lead and demonstrator | Verify genuine author history and accepted contribution rules. Prepare the [12-minute sequence and Q&A](DEMO_SCRIPT.md), rehearse on a disposable instance and use the [demo checklist](FINAL_DEMO_CHECKLIST.md). | Genuine contribution record and live demonstration with team Q&A. | Repository history by actual contributor, team roster, attributed deliverables and instructor assessment. |

## Live SMTP macOS setup

In the same activated virtual environment and with the same fresh `SECURESHOP_DB` used by the café, set the relay shown below. Replace the sample host and address with the mailbox owner's authorized settings. Use the terminal prompt for the app password.

```zsh
export SECURESHOP_SMTP_HOST='smtp.example.test' SECURESHOP_SMTP_PORT=465
export SECURESHOP_SMTP_USER='demo-mailbox@example.test'
read -s 'SECURESHOP_SMTP_PASS?SMTP app password: '
export SECURESHOP_SMTP_PASS
printf '\n'
python app.py
```

Only retain the redacted mail result. Use `unset SECURESHOP_SMTP_PASS` when finished.
