"""Measure transport header generation for the app's two deployment modes."""

from http.cookies import SimpleCookie
import json
import os
import unittest
from unittest.mock import patch
from urllib.request import build_opener

from test_app import WebTestHelpers


class TransportComparisonTests(WebTestHelpers, unittest.TestCase):
    def observe_transport_headers(self, https_setting):
        with patch.dict(os.environ, {'SECURESHOP_HTTPS': https_setting}):
            status, _, headers = self.get('/login', opener=build_opener())
        cookie = SimpleCookie(headers['Set-Cookie'])['sid']
        return status, bool(cookie['secure']), bool(headers['Strict-Transport-Security'])

    def test_https_mode_marks_cookie_secure_and_emits_hsts(self):
        local = self.observe_transport_headers('0')
        deployment = self.observe_transport_headers('1')
        self.assertEqual(local, (200, False, False))
        self.assertEqual(deployment, (200, True, True))
        print('CONTROL_COMPARISON ' + json.dumps({
            'topic': 7,
            'case': self.id(),
            'naive_result': f'Local HTTP mode: HTTP {local[0]}, Secure cookie={local[1]}, HSTS={local[2]}.',
            'secure_result': f'HTTPS-proxy mode: Secure cookie={deployment[1]}, HSTS={deployment[2]}. '
                             'This tests generated headers over loopback only.',
            'secure_http_status': deployment[0],
        }, sort_keys=True))
