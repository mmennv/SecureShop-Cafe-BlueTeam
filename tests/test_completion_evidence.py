"""Focused defense-side tests for the shipped café and operator's CLI."""
import base64
import json
import re
import sqlite3
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from types import SimpleNamespace
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

import app
from auth_security import match_totp_step, totp_at
import manage_saml
from passkey_security import b64u
from test_app import WebTestHelpers


class TotpReferenceTests(unittest.TestCase):
    def test_sha1_vectors_and_time_window(self):
        # Public reference seed from RFC 6238, Appendix B.
        seed = base64.b32encode(b'12345678901234567890').decode()
        expected = {59: '287082', 1111111109: '081804', 1111111111: '050471',
                    1234567890: '005924', 2000000000: '279037', 20000000000: '353130'}
        for timestamp, code in expected.items():
            with self.subTest(timestamp=timestamp):
                self.assertEqual(totp_at(seed, timestamp), code)
                self.assertEqual(match_totp_step(seed, code, now=timestamp), timestamp // 30)
        self.assertEqual(match_totp_step(seed, expected[59], now=60), 1)
        self.assertIsNone(match_totp_step(seed, expected[59], now=91))
        print('SECURE_EVIDENCE TOTP: six RFC 6238 SHA-1 vectors and acceptance-window checks passed.')


class CompletionHttpTests(WebTestHelpers, unittest.TestCase):
    def test_shared_source_login_budget_blocks_before_password_verification(self):
        key = app.token_hash('login|127.0.0.1')
        with app.db() as connection, app.transaction(connection):
            connection.executemany('INSERT INTO login_attempts(key_hash, at) VALUES(?,?)',
                                   [(key, int(time.time()))] * app.LOGIN_IP_LIMIT)
        try:
            with patch.object(app, 'verify_password', wraps=app.verify_password) as verify:
                blocked_status = self.login('unused-budget@example.test', 'local test password')[0]
            self.assertEqual(blocked_status, 429)
            verify.assert_not_called()
        finally:
            with app.db() as connection:
                connection.execute('DELETE FROM login_attempts WHERE key_hash=?', (key,))
        print(f'SECURE_EVIDENCE Shared source login quota: HTTP {blocked_status}, zero password verifier calls.')

    def test_taken_and_new_registration_each_perform_password_hash(self):
        taken, _ = self.create_user('hash-taken@example.test')
        fixture = {'name': 'Hash fixture', 'password': 'temporary comparison password'}
        with patch.object(app, 'send_mail') as deliver, patch.object(app, 'hash_password', wraps=app.hash_password) as password_hash:
            existing = self.post('/register', {**fixture, 'email': taken})
            created = self.post('/register', {**fixture, 'email': 'hash-new@example.test'})
        self.assertEqual((existing[0], created[0]), (200, 200))
        self.assertEqual(existing[1], created[1])
        self.assertEqual(password_hash.call_count, 2)
        self.assertEqual(deliver.call_count, 1)
        print('SECURE_EVIDENCE Registration: two HTTP 200 responses with identical bodies, two password hashes, one verification delivery.')

    def test_passkey_listing_is_account_scoped_and_expired_challenge_is_rejected(self):
        primary = self.create_user('primary-passkey@example.test')
        secondary = self.create_user('secondary-passkey@example.test')
        public_key = ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        ids = [b64u(b'primary-fixture'), b64u(b'secondary-fixture')]
        with app.db() as connection, app.transaction(connection):
            for credential, account in zip(ids, (primary, secondary)):
                connection.execute('INSERT INTO passkeys(credential_id,user_id,public_key,sign_count,created_at) '
                                   'SELECT ?,id,?,0,0 FROM users WHERE email=?',
                                   (credential, public_key, account[0]))
        self.assertEqual(self.login(*primary)[0], 200)
        status, body, _ = self.post('/passkey/auth/start', {})
        self.assertEqual(status, 200)
        self.assertEqual([item['id'] for item in json.loads(body)['allowCredentials']], ids[:1])
        self.assertEqual(self.post('/passkey/start', {'password': primary[1]})[0], 200)
        cookie = next(cookie.value for cookie in self.jar if cookie.name == 'sid')
        with app.db() as connection:
            connection.execute('UPDATE passkey_challenges SET expires_at=0 WHERE session_hash=?',
                               (app.token_hash(cookie),))
        expired, result, _ = self.post('/passkey/finish', {'credential': '{}'})
        self.assertEqual(expired, 403)
        self.assertEqual(json.loads(result)['error'], 'Registration challenge expired')
        print(f'SECURE_EVIDENCE Passkey: account credential listing HTTP {status} with one matching key; '
              f'expired registration challenge HTTP {expired}.')

    def test_two_tabs_cannot_use_different_keys_to_charge_the_same_cart_twice(self):
        email, password = self.create_user('checkout-tabs@example.test')
        self.assertEqual(self.login(email, password)[0], 200)
        self.assertEqual(self.post('/cart/add', {'product_id': '1', 'qty': '1'})[0], 200)
        with app.db() as connection:
            stock, price = connection.execute('SELECT stock,price_cents FROM products WHERE id=1').fetchone()
        pattern = r'name="key" value="([^"]+)"'
        keys = [re.search(pattern, self.get('/checkout')[1]).group(1) for _ in range(2)]
        self.assertNotEqual(*keys)
        first = self.checkout(key=keys[0])[0]
        second = self.checkout(key=keys[1])[0]
        self.assertEqual((first, second), (200, 400))
        with app.db() as connection:
            count, total = connection.execute('SELECT COUNT(*),SUM(total_cents) FROM orders '
                                              'JOIN users ON users.id=orders.user_id WHERE email=?',
                                              (email,)).fetchone()
            remaining = connection.execute('SELECT stock FROM products WHERE id=1').fetchone()[0]
        self.assertEqual((count, total, remaining), (1, price, stock - 1))
        print(f'SECURE_EVIDENCE Checkout with distinct request keys: HTTP {first} then {second}; '
              f'{count} order, {total} cents, one item deducted.')

    def test_saml_operator_can_link_and_unlink_without_locking_during_prompt(self):
        email, _ = self.create_user('operator-link@example.test')
        with app.db() as connection:
            user_id = connection.execute('SELECT id FROM users WHERE email=?', (email,)).fetchone()[0]
        idp = SimpleNamespace(issuer='urn:secureshop:operator-fixture')

        def enter_subject(_):
            with sqlite3.connect(app.DB_FILE, timeout=0.1) as database:
                database.execute('BEGIN IMMEDIATE')
            return 'operator-fixture-customer'

        with patch.object(manage_saml.Settings, 'from_environment', return_value=idp), redirect_stdout(StringIO()):
            with patch('sys.argv', ['manage_saml.py', 'link', str(user_id)]), patch(
                    'builtins.input', side_effect=enter_subject):
                manage_saml.main()
            with app.db() as connection:
                observed = connection.execute('SELECT issuer,subject,user_id FROM saml_links').fetchone()
                self.assertEqual(tuple(observed), (idp.issuer, 'operator-fixture-customer', user_id))
            with patch('sys.argv', ['manage_saml.py', 'unlink', str(user_id)]):
                manage_saml.main()
        with app.db() as connection:
            self.assertIsNone(connection.execute('SELECT 1 FROM saml_links WHERE user_id=?', (user_id,)).fetchone())
        print('SECURE_EVIDENCE SAML operator CLI: the prompt allowed another SQLite writer; link and unlink verified.')

    def test_saml_operator_rejects_admin_and_duplicate_link(self):
        regular = self.create_user('operator-duplicate@example.test')
        admin = self.create_user('operator-admin@example.test')
        with app.db() as connection:
            user_id = connection.execute('SELECT id FROM users WHERE email=?', (regular[0],)).fetchone()[0]
            admin_id = connection.execute('SELECT id FROM users WHERE email=?', (admin[0],)).fetchone()[0]
            connection.execute("UPDATE users SET role='admin' WHERE id=?", (admin_id,))
        idp = SimpleNamespace(issuer='urn:secureshop:operator-denial')
        with patch.object(manage_saml.Settings, 'from_environment', return_value=idp), patch(
                'builtins.input', return_value='operator-unique-subject'), redirect_stdout(StringIO()):
            with patch('sys.argv', ['manage_saml.py', 'link', str(user_id)]):
                manage_saml.main()
                with redirect_stderr(StringIO()), self.assertRaises(SystemExit) as duplicate:
                    manage_saml.main()
            with patch('sys.argv', ['manage_saml.py', 'link', str(admin_id)]):
                with redirect_stderr(StringIO()), self.assertRaises(SystemExit) as rejected_admin:
                    manage_saml.main()
        self.assertEqual((duplicate.exception.code, rejected_admin.exception.code), (2, 2))
        with app.db() as connection:
            self.assertEqual(connection.execute('SELECT COUNT(*) FROM saml_links WHERE issuer=?',
                                                (idp.issuer,)).fetchone()[0], 1)
        print('SECURE_EVIDENCE SAML operator CLI: duplicate and administrator denied; one approved binding remains.')
