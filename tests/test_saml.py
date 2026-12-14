"""Offline IdP fixtures use in-memory, ephemeral signing keys."""
import base64
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import importlib.util
import re
from pathlib import Path
import tempfile
import time
import unittest
from urllib.parse import parse_qs, urlencode, urlsplit
import urllib.request
from unittest.mock import patch
import zlib

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

import app
import saml_security as saml
from test_app import WebTestHelpers


def utc(value):
    return datetime.fromtimestamp(value, timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def signing_identity(*, last_day=1):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Disposable test IdP')])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(days=2))
            .not_valid_after(now + timedelta(days=last_day)).sign(key, hashes.SHA256()))
    return key, cert.public_bytes(serialization.Encoding.PEM)


def response(settings, request_id, key, certificate, **overrides):
    from lxml import etree
    from signxml import XMLSigner

    now = int(time.time())
    assertion_id = overrides.get('assertion_id', '_fixture_assertion')
    envelope = etree.Element(saml.tag(saml.PROTOCOL, 'Response'), ID='_fixture_response',
                             Version='2.0', IssueInstant=utc(now), InResponseTo=request_id,
                             Destination=overrides.get('destination', settings.acs),
                             nsmap={'samlp': saml.PROTOCOL, 'saml': saml.SAML, 'ds': saml.DS})
    etree.SubElement(envelope, saml.tag(saml.SAML, 'Issuer')).text = settings.issuer
    status = etree.SubElement(envelope, saml.tag(saml.PROTOCOL, 'Status'))
    etree.SubElement(status, saml.tag(saml.PROTOCOL, 'StatusCode'), Value=saml.SUCCESS)
    assertion = etree.SubElement(envelope, saml.tag(saml.SAML, 'Assertion'), ID=assertion_id,
                                 Version='2.0', IssueInstant=utc(now))
    etree.SubElement(assertion, saml.tag(saml.SAML, 'Issuer')).text = overrides.get('issuer', settings.issuer)
    etree.SubElement(assertion, saml.tag(saml.DS, 'Signature'), Id='placeholder')
    subject = etree.SubElement(assertion, saml.tag(saml.SAML, 'Subject'))
    etree.SubElement(subject, saml.tag(saml.SAML, 'NameID'),
                     Format=overrides.get('format', saml.NAME_FORMAT)).text = overrides.get('subject', 'customer-stable-id')
    confirm = etree.SubElement(subject, saml.tag(saml.SAML, 'SubjectConfirmation'), Method=saml.BEARER)
    etree.SubElement(confirm, saml.tag(saml.SAML, 'SubjectConfirmationData'),
                     NotOnOrAfter=utc(now + 120), InResponseTo=overrides.get('correlation', request_id),
                     Recipient=overrides.get('recipient', settings.acs))
    conditions = etree.SubElement(assertion, saml.tag(saml.SAML, 'Conditions'),
                                  NotBefore=utc(now + overrides.get('starts', -10)),
                                  NotOnOrAfter=utc(now + overrides.get('expires', 120)))
    restriction = etree.SubElement(conditions, saml.tag(saml.SAML, 'AudienceRestriction'))
    etree.SubElement(restriction, saml.tag(saml.SAML, 'Audience')).text = overrides.get('audience', settings.entity_id)
    authn = etree.SubElement(assertion, saml.tag(saml.SAML, 'AuthnStatement'), AuthnInstant=utc(now))
    if 'session_end' in overrides:
        authn.set('SessionNotOnOrAfter', overrides['session_end'])
    if not overrides.get('missing_context'):
        context = etree.SubElement(authn, saml.tag(saml.SAML, 'AuthnContext'))
        etree.SubElement(context, saml.tag(saml.SAML, 'AuthnContextClassRef')).text = (
            'urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport')
    attributes = etree.SubElement(assertion, saml.tag(saml.SAML, 'AttributeStatement'))
    role = etree.SubElement(attributes, saml.tag(saml.SAML, 'Attribute'), Name='role')
    etree.SubElement(role, saml.tag(saml.SAML, 'AttributeValue')).text = 'admin'
    if overrides.get('unsigned'):
        assertion.remove(assertion.find(saml.tag(saml.DS, 'Signature')))
    else:
        verified_shape = XMLSigner(c14n_algorithm='http://www.w3.org/2001/10/xml-exc-c14n#').sign(
            assertion, key=key, cert=certificate, reference_uri='#' + assertion_id)
        envelope.replace(assertion, verified_shape)
    return base64.b64encode(etree.tostring(envelope)).decode()


class CaptureRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


@unittest.skipUnless(importlib.util.find_spec('signxml'), 'Install requirements-saml.txt for signed IdP tests')
class SamlTests(WebTestHelpers, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.key, cls.cert = signing_identity()
        cls.settings = saml.Settings('http://localhost:8001', 'urn:secureshop:test', 'urn:secureshop:test-idp',
                                     'http://localhost:8911/idp', cls.cert)

    def setUp(self):
        super().setUp()
        self.no_redirect = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar), CaptureRedirect())

    def link(self, email, *, mfa=False, confirmed=True):
        from auth_security import new_totp_secret

        self.create_user(email)
        with app.db() as c:
            user = c.execute('SELECT id FROM users WHERE email=?', (email,)).fetchone()['id']
            c.execute('INSERT INTO saml_links(issuer,subject,user_id) VALUES(?,?,?)',
                      (self.settings.issuer, 'customer-stable-id', user))
            c.execute('UPDATE users SET totp_secret=?,confirmed=? WHERE id=?',
                      (new_totp_secret() if mfa else None, confirmed, user))
        self.addCleanup(self.clear_links)
        return user

    def clear_links(self):
        with app.db() as c:
            c.execute('DELETE FROM saml_links')

    def start(self):
        r = self.request('POST', '/saml/login', {'csrf': self.csrf()}, opener=self.no_redirect)
        self.assertEqual(r[0], 303)
        query = parse_qs(urlsplit(r[2]['Location']).query)
        xml = zlib.decompress(base64.b64decode(query['SAMLRequest'][0]), -15)
        req_id = re.search(rb' ID="([^"]+)"', xml).group(1).decode()
        return req_id, query['RelayState'][0]

    def finish(self, request_id, relay, **values):
        return self.request('POST', '/saml/acs', {
            'RelayState': relay,
            'SAMLResponse': response(self.settings, request_id, self.key, self.cert, **values),
        }, opener=self.no_redirect)

    def test_disabled_routes_and_login_option(self):
        self.assertEqual(self.get('/saml/metadata')[0], 404)
        self.assertNotIn('Login with SAML', self.get('/login')[1])
        self.assertEqual(self.request('POST', '/saml/acs', {'RelayState': 'invalid'})[0], 404)

    def test_metadata_sp_initiation_callback_local_role_replay_and_logout(self):
        self.link('federated@example.test')
        with patch.object(app, 'SAML_SETTINGS', self.settings):
            self.assertIn(self.settings.acs, self.get('/saml/metadata')[1])
            self.assertIn('Login with SAML', self.get('/login')[1])
            self.assertEqual(self.request('POST', '/saml/login', {'csrf': 'missing'})[0], 403)
            req_id, relay = self.start()
            self.jar.clear(name='sid', domain='127.0.0.1', path='/')
            r = self.finish(req_id, relay, assertion_id='_signed_valid')
            self.assertEqual(r[0], 303)
            self.assertEqual(r[2]['Location'], '/account')
            self.assertIn('federated@example.test', self.get('/account')[1])
            self.assertEqual(self.get('/admin')[0], 403)
            self.post('/logout', {})
            self.assertEqual(self.get('/account')[0], 401)
            another_req, another_relay = self.start()
            self.assertEqual(self.finish(another_req, another_relay, assertion_id='_signed_valid')[0], 403)

    def test_existing_mfa_and_safe_local_mapping(self):
        self.link('with-mfa@example.test', mfa=True)
        with patch.object(app, 'SAML_SETTINGS', self.settings):
            req_id, relay = self.start()
            self.assertEqual(self.finish(req_id, relay, subject='with-mfa@example.test')[0], 403)
            req_id, relay = self.start()
            r = self.finish(req_id, relay, assertion_id='_signed_mfa')
            self.assertEqual(r[0], 303)
            self.assertEqual(r[2]['Location'], '/mfa')
            self.assertEqual(self.get('/account')[0], 401)

    def test_local_admin_and_unconfirmed_customer_cannot_use_saml(self):
        user_id = self.link('role-changed@example.test', confirmed=False)
        with patch.object(app, 'SAML_SETTINGS', self.settings):
            req_id, relay = self.start()
            self.assertEqual(self.finish(req_id, relay, assertion_id='_unconfirmed')[0], 403)
            with app.db() as c:
                c.execute("UPDATE users SET role='admin',confirmed=1 WHERE id=?", (user_id,))
            req_id, relay = self.start()
            self.assertEqual(self.finish(req_id, relay, assertion_id='_promoted')[0], 403)

    def test_browser_state_is_required(self):
        self.link('browser-binding@example.test')
        with patch.object(app, 'SAML_SETTINGS', self.settings):
            req_id, relay = self.start()
            self.jar.clear()
            self.assertEqual(self.finish(req_id, relay)[0], 403)
            self.assertEqual(self.get('/account')[0], 401)

    def test_cryptographic_trust_and_signed_protocol_constraints(self):
        req_id = '_fixture_request'
        wrong_key, wrong_cert = signing_identity()
        bad = (
            {'issuer': 'urn:another-idp'}, {'audience': 'urn:another-sp'},
            {'destination': self.settings.origin + '/unrelated'},
            {'recipient': self.settings.origin + '/unrelated'},
            {'starts': 60}, {'expires': -1}, {'correlation': '_other_fixture_request'},
            {'format': 'urn:example:unsupported-name-format'}, {'unsigned': True},
        )
        for fields in bad:
            with self.subTest(fields=fields), self.assertRaises(saml.SamlRejected):
                saml.verify(self.settings, response(self.settings, req_id, self.key, self.cert, **fields),
                            req_id, time.time())
        with self.assertRaises(saml.SamlRejected):
            saml.verify(self.settings, response(self.settings, req_id, wrong_key, wrong_cert), req_id, time.time())
        with self.assertRaises(saml.SamlRejected):
            saml.verify(self.settings, 'not base64!', req_id, time.time())
        with self.assertRaises(saml.SamlRejected):
            saml.verify(replace(self.settings, certificate=wrong_cert),
                        response(self.settings, req_id, self.key, self.cert), req_id, time.time())

    def test_signed_authentication_statement_requires_context_and_valid_session_end(self):
        req_id = '_fixture_statement'
        for fields in ({'missing_context': True}, {'session_end': ''}, {'session_end': utc(time.time() - 1)}):
            with self.subTest(fields=fields), self.assertRaises(saml.SamlRejected):
                saml.verify(self.settings, response(self.settings, req_id, self.key, self.cert, **fields),
                            req_id, time.time())

    def test_signed_response_with_expired_pinned_certificate_is_rejected(self):
        key, certificate = signing_identity(last_day=-1)
        settings = replace(self.settings, certificate=certificate)
        req_id = '_fixture_expired_certificate'
        signed = response(settings, req_id, key, certificate)
        with self.assertRaises(saml.SamlRejected):
            saml.verify(settings, signed, req_id, time.time())

    def test_acs_profile_rejects_extra_assertion_and_doctype(self):
        from lxml import etree

        req_id = '_fixture_xml_profile'
        signed = response(self.settings, req_id, self.key, self.cert)
        raw = base64.b64decode(signed)
        envelope = etree.fromstring(raw)
        etree.SubElement(envelope, saml.tag(saml.SAML, 'Assertion'))
        for altered in (etree.tostring(envelope), b'<!DOCTYPE fixture>' + raw):
            with self.assertRaises(saml.SamlRejected):
                saml.verify(self.settings, base64.b64encode(altered), req_id, time.time())

    def test_https_configuration_requires_secure_cookie_and_idp_transport(self):
        with tempfile.TemporaryDirectory() as temp:
            pem = Path(temp, 'test-idp.pem')
            pem.write_bytes(self.cert)
            configured = {
                'SECURESHOP_SAML_ENABLED': '1', 'SECURESHOP_HTTPS': '1',
                'SECURESHOP_SAML_ORIGIN': 'https://cafe.example.test',
                'SECURESHOP_SAML_IDP_SSO': 'https://idp.example.test/sign-in',
                'SECURESHOP_SAML_IDP_ENTITY': self.settings.issuer,
                'SECURESHOP_SAML_IDP_CERT': str(pem),
            }
            settings = saml.Settings.from_environment(configured)
            self.assertEqual(settings.flow_cookie_name, '__Host-secureshop-saml')
            self.assertIn('; Secure; SameSite=None', settings.flow_cookie('fixture'))
            with self.assertRaises(ValueError):
                saml.Settings.from_environment({**configured, 'SECURESHOP_HTTPS': '0'})
            with self.assertRaises(ValueError):
                saml.Settings.from_environment({**configured, 'SECURESHOP_SAML_IDP_SSO': 'http://localhost:8911/'})

    def test_same_signed_callback_retried_concurrently_creates_one_session(self):
        self.link('concurrent-saml@example.test')
        with patch.object(app, 'SAML_SETTINGS', self.settings):
            req_id, relay = self.start()
            data = urlencode({'RelayState': relay,
                              'SAMLResponse': response(self.settings, req_id, self.key, self.cert,
                                                       assertion_id='_signed_concurrent_fixture')}).encode()
            cookie_header = '; '.join(f'{cookie.name}={cookie.value}' for cookie in self.jar)

            def callback(_):
                opener = urllib.request.build_opener(CaptureRedirect())
                req = urllib.request.Request(self.base + '/saml/acs', data=data,
                                             headers={'Cookie': cookie_header})
                try:
                    with opener.open(req, timeout=15) as incoming:
                        return incoming.status
                except urllib.error.HTTPError as error:
                    with error:
                        return error.code

            with ThreadPoolExecutor(max_workers=2) as pool:
                statuses = sorted(pool.map(callback, range(2)))
            self.assertEqual(statuses, [303, 403])
            with app.db() as connection:
                rows = connection.execute('SELECT COUNT(*) FROM sessions JOIN users ON users.id=sessions.user_id '
                                          'WHERE users.email=?', ('concurrent-saml@example.test',)).fetchone()
                self.assertEqual(rows[0], 1)
            print(f'SECURE_EVIDENCE SAML fixture callback retry: HTTP {statuses}, authenticated session rows {rows[0]}')
            accepted = self.http_check('POST', '/saml/acs', 'accepted signed fixture callback', 303, statuses[0], follow_redirects=False)
            denied = self.http_check('POST', '/saml/acs', 'duplicate delivery of the same fixture callback', 403, statuses[1], follow_redirects=False)
            self.record_http([26], [accepted, denied], ['Exactly one authenticated fixture session was stored.'])
