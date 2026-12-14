"""Compare inert baseline records with observations from the protected café."""

from http.client import parse_headers
from io import BytesIO
import json
import secrets
import unittest
from unittest.mock import patch

import app
from auth_security import verify_password
from test_app import WebTestHelpers


class ControlComparisonTests(WebTestHelpers, unittest.TestCase):
    def record_comparison(self, topic, baseline, protected, status):
        print('CONTROL_COMPARISON ' + json.dumps({
            'topic': topic,
            'case': self.id(),
            'naive_result': baseline,
            'secure_result': protected,
            'secure_http_status': status,
        }, sort_keys=True))

    def test_registration_password_storage(self):
        password = secrets.token_urlsafe(24)
        synthetic_record = {'stored_value': password}
        self.assertEqual(synthetic_record['stored_value'], password)

        email = 'storage-comparison@example.test'
        with patch.object(app, 'send_mail'):
            status, _, _ = self.post('/register', {'name': 'Storage check', 'email': email, 'password': password})
        self.assertEqual(status, 200)
        with app.db() as connection:
            row = connection.execute('SELECT password_hash FROM pending_registrations WHERE email=?',
                                     (email,)).fetchone()
        self.assertIsNotNone(row)
        stored = row['password_hash']
        self.assertTrue(stored.startswith('$argon2id$'))
        self.assertNotIn(password, stored)
        self.assertTrue(verify_password(password, stored))
        self.record_comparison(8, 'The synthetic in-memory record exposed the original marker.',
                               'Registration stored a verifiable Argon2id hash without the marker.', status)

    def test_login_response_header_baseline(self):
        headers_only = parse_headers(BytesIO(b'Content-Type: text/html; charset=utf-8\r\n\r\n'))
        names = (
            'Content-Security-Policy', 'X-Frame-Options', 'X-Content-Type-Options',
            'Referrer-Policy', 'Permissions-Policy', 'Cache-Control',
        )
        baseline_count = sum(name in headers_only for name in names)
        self.assertEqual(baseline_count, 0)

        status, _, headers = self.get('/login')
        self.assertEqual(status, 200)
        protected_count = sum(name in headers for name in names)
        self.assertEqual(protected_count, len(names))
        self.assertEqual(headers['X-Frame-Options'], 'DENY')
        self.assertEqual(headers['X-Content-Type-Options'], 'nosniff')
        self.assertIn("frame-ancestors 'none'", headers['Content-Security-Policy'])
        self.assertEqual(headers['Cache-Control'], 'no-store')
        self.record_comparison(46, f'Offline header record had {baseline_count}/{len(names)} selected headers.',
                               f'Protected GET /login returned {protected_count}/{len(names)} selected headers.',
                               status)
