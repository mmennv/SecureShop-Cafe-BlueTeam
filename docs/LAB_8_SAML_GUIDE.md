# Lab 8 SAML integration

SecureShop implements an SP-initiated SAML 2.0 profile. Install `requirements-saml.txt` to run the signed tests or enable it. Start with the feature disabled when the IdP is unconfigured. Explicitly enabling it with invalid configuration prevents startup.

## Configure a test or organization IdP

1. Pick a controlled IdP that supports unsigned HTTP-Redirect AuthnRequests and a signed Assertion inside an HTTP-POST Response. Require a persistent NameID scoped to this SP. Use RSA with SHA-256/384/512 or ECDSA with SHA-256 and a SHA-2 digest. Export the IdP's signing certificate and verify its fingerprint through a trusted operator channel.
2. Set `SECURESHOP_SAML_ENABLED=1`, `SECURESHOP_SAML_ORIGIN`, `SECURESHOP_SAML_IDP_ENTITY`, `SECURESHOP_SAML_IDP_SSO` and `SECURESHOP_SAML_IDP_CERT` to the origin, IdP entity ID, IdP SSO endpoint and local certificate file. Optionally set `SECURESHOP_SAML_SP_ENTITY`; it defaults to the metadata URL. Treat the settings as local deployment configuration.
3. In the IdP, import or read the SP metadata at `/saml/metadata`. Configure the ACS as the exact origin plus `/saml/acs` and use the metadata entity ID for Audience. Enable one direct signed Assertion, a single matching audience and bearer confirmation containing Recipient, expiry and `InResponseTo`. Configure UTC timestamps and an assertion lifetime of at most ten minutes. A signed outer Response may accompany the required signed Assertion. Attribute values, including e-mail and role, have no effect on identity mapping.
4. Create and confirm a café customer. Use its local numeric ID from Admin and run `python manage_saml.py link <customer-id>` with the same environment and database as the app. Enter the persistent NameID through the prompt after your IdP administrator confirms the identity. The database prevents duplicate bindings. Use `python manage_saml.py unlink <customer-id>` to remove the mapping for future logins.
5. Sign out locally, go to **Log in → Login with SAML**, authenticate at the IdP and verify the café account and any enrolled local MFA or enforced passkey gate. Check the audit log for event names only. Sign-out ends the café session. End your IdP session separately for a fresh IdP authentication.

For a cross-site IdP use HTTPS for both the SP and IdP, terminate TLS at a reverse proxy that reaches this app over loopback, and set `SECURESHOP_HTTPS=1`. The correlation cookie is host-only, `Secure`, `HttpOnly`, `SameSite=None`, and expires after five minutes. Plain HTTP supports only a same-site HTTP IdP on `localhost` for development. Use distinct ports for SP and IdP. Browser privacy changes can still suppress cross-site cookies.

The course deck references `samltest.id`. Its service was reported unavailable and this project was verified with an offline signed fixture. Use a controlled IdP for live testing. [Service availability discussion](https://www.drupal.org/project/samlauth/issues/3448714)

## Offline and security verification

The test suite generates a short-lived key/certificate pair in memory, signs SAML assertions, verifies a real ACS exchange over loopback and checks rejected issuer, audience, endpoint, timing, request binding, signature and identity values. It checks replay, SAML disabled mode, local logout and the MFA handoff. No live IdP endpoint is contacted.

`saml_security.py` bounds the form, parses without network or external entity resolution, rejects DTD/comment/extra-assertion structures, requires a unique direct signature referencing the chosen assertion and reads identity only from SignXML’s verified subtree. The server also checks the matching outer response fields, signed bearer information and pinned certificate validity. The ACS atomically claims a live login and reserves the assertion ID before creating a local session. Confirmed customers are the only role eligible for federation. An IdP cannot auto-provision or elevate a user. Password login remains the route for local administrators. The integration supports local logout. SAML Single Logout, assertion encryption, SP request signing and unsolicited IdP flows are outside this profile.

SignXML documentation recommends validating the expected signature location and consuming the verified subtree. [SignXML documentation](https://pypi.org/project/signxml/)

## macOS live-IdP test

**PENDING LIVE IDP TEST.** The release used signed offline assertions and a real loopback HTTP callback. A team-controlled provider endpoint and authorized test account were not provided.

Use the [README](../README.md#run-on-macos) to create a fresh demo database. Keep that database selected in both terminals. After establishing the team-owned IdP endpoint and certificate, replace the sample settings below with the administrator's exact origin, entity ID, endpoint and public signing certificate. Run the HTTPS SP through the team's local TLS reverse proxy. The proxy's browser-facing hostname and port must match the origin configured with the IdP.

```sh
source .venv/bin/activate
python -m pip install -r requirements-saml.txt
export SECURESHOP_HOST=127.0.0.1 SECURESHOP_PORT=8001
export SECURESHOP_HTTPS=1 SECURESHOP_SAML_ENABLED=1
export SECURESHOP_SAML_ORIGIN='https://cafe.example.test'
export SECURESHOP_PUBLIC_ORIGIN="$SECURESHOP_SAML_ORIGIN"
export SECURESHOP_SAML_IDP_ENTITY='urn:example:controlled-idp'
export SECURESHOP_SAML_IDP_SSO='https://idp.example.test/sign-in'
export SECURESHOP_SAML_IDP_CERT='/absolute/path/to/verified-idp-public.pem'
python app.py
```

1. Import the running café's `/saml/metadata` into the controlled IdP and configure the exact assertion consumer service and audience. Request an unsigned Redirect AuthnRequest with a signed POST assertion, a persistent NameID, bearer request correlation and a valid authentication context.
2. In the same activated environment, query the test Admin panel for the customer ID and run `python manage_saml.py link <customer-id>`. Use the IdP-provided persistent subject for that customer.
3. Sign out and use the SAML button from the configured HTTPS café address. Observe the correct customer and any local factor screen. Check local logout, role isolation and audit events without copying signed messages or cookies into the report.
4. Record provider, browser/version, TLS setup and outcome. Return to the disabled profile when the demo is over.
