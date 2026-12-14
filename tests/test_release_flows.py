import concurrent.futures
import html
import re
from urllib.parse import urlencode
import unittest
from unittest.mock import patch
import urllib.error
import urllib.request

import app
from test_app import WebTestHelpers


class ReleaseFlowTests(WebTestHelpers, unittest.TestCase):
    def test_anonymous_catalogue_starts_session_without_redirect(self):
        with urllib.request.urlopen(self.base + '/?q=Spanish+Latte') as response:
            self.assertEqual(response.status, 200)
            self.assertEqual(response.url, self.base + '/?q=Spanish+Latte')
            self.assertIn(b'Spanish Latte', response.read())
            self.assertIn('HttpOnly', response.headers['Set-Cookie'])

    def test_headers_and_malformed_fields(self):
        for path, status in (('/login', 200), ('/static/style.css', 200), ('/absent', 404), ('/?q=x&q=y', 400)):
            with self.subTest(path=path):
                got, _, headers = self.get(path)
                self.assertEqual(got, status)
                self.assertEqual(headers['Cache-Control'], 'no-store')
                self.assertEqual(headers['X-Frame-Options'], 'DENY')
                self.assertEqual(headers['X-Content-Type-Options'], 'nosniff')
                self.assertEqual(headers['Referrer-Policy'], 'no-referrer')
                self.assertIn('geolocation=(self)', headers['Permissions-Policy'])
                self.assertIsNone(headers['Strict-Transport-Security'])
        req = urllib.request.Request(self.base + '/newsletter', data=b'email=a&email=b', method='POST')
        req.add_header('Content-Type', 'application/x-www-form-urlencoded')
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self.client.open(req)
        self.assertEqual(ctx.exception.code, 400)
        ctx.exception.close()
        self.assertEqual(self.request('POST', '/newsletter', {'csrf': 'é', 'email': 'fixture@example.test'})[0], 403)

    def test_cart_update_remove_and_credit_decline_is_atomic(self):
        email, password = self.create_user('cart-edits@example.test')
        self.login(email, password)
        self.assertEqual(self.post('/cart/add', {'product_id': '1', 'qty': '1'})[0], 200)
        self.assertIn('$49.98', self.post('/cart/update', {'product_id': '1', 'qty': '2'})[1])
        with app.db() as c:
            stock = c.execute('SELECT stock FROM products WHERE id=1').fetchone()[0]
            c.execute('UPDATE users SET credit_cents=0 WHERE email=?', (email,))
        status, body, _ = self.checkout()
        self.assertEqual(status, 400)
        self.assertIn('Insufficient store credit', body)
        with app.db() as c:
            self.assertEqual(c.execute('SELECT stock FROM products WHERE id=1').fetchone()[0], stock)
            self.assertEqual(c.execute('SELECT COUNT(*) FROM orders JOIN users ON users.id=orders.user_id WHERE email=?',
                                       (email,)).fetchone()[0], 0)
        self.assertIn('$49.98', self.get('/cart')[1])
        self.assertIn('$0.00', self.post('/cart/update', {'product_id': '1', 'qty': '0'})[1])

    def test_newsletter_issues_one_recipient_coupon_on_concurrent_signups(self):
        recipient = 'newsletter-recipient@example.test'
        fields = {'email': recipient, 'csrf': self.csrf()}
        with patch.object(app, 'send_mail') as mail, concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
            results = list(pool.map(lambda _: self.request('POST', '/newsletter', fields)[0], range(3)))
        self.assertEqual(results, [200, 200, 200])
        self.assertEqual(mail.call_count, 1)
        with app.db() as c:
            coupon = c.execute('SELECT code FROM coupons JOIN newsletters ON coupons.id=newsletters.coupon_id '
                               'WHERE email=?', (recipient,)).fetchone()['code']
        self.login(*self.create_user('different-customer@example.test'))
        self.post('/cart/add', {'product_id': '1', 'qty': '1'})
        self.assertEqual(self.checkout({'coupon': coupon})[0], 400)
        self.post('/logout', {})
        self.login(*self.create_user(recipient))
        self.post('/cart/add', {'product_id': '1', 'qty': '1'})
        self.assertIn('Discount: $2.49', self.checkout({'coupon': coupon})[1])
        self.post('/cart/add', {'product_id': '1', 'qty': '1'})
        self.assertEqual(self.checkout({'coupon': coupon})[0], 400)

    def test_admin_authorization_lab_persists_only_permitted_grants(self):
        email, password = self.create_user('authz-lab@example.test')
        self.assertEqual(self.get('/admin/authorization')[0], 401)
        self.login(email, password)
        self.assertEqual(self.get('/admin/authorization')[0], 403)
        self.assertEqual(self.post('/admin/authorization', {'scenario': 'share-recipe'})[0], 403)
        self.post('/logout', {})
        with app.db() as c:
            c.execute("UPDATE users SET role='admin' WHERE email=?", (email,))
        self.login(email, password)
        self.assertEqual(self.get('/admin/authorization')[0], 200)
        self.assertEqual(self.post('/admin/authorization', {'scenario': 'share-pricing'})[0], 403)
        self.assertEqual(self.post('/admin/authorization', {'scenario': 'share-recipe'})[0], 200)
        with app.db() as c:
            grants = c.execute('SELECT record_id,reader_id FROM authorization_demo_grants').fetchall()
            self.assertEqual([tuple(row) for row in grants], [('seasonal-recipe', 2)])

    def test_admin_can_maintain_products_coupons_and_customers(self):
        admin, password = self.create_user('shop-owner@example.test')
        customer, _ = self.create_user('managed-customer@example.test')
        with app.db() as c:
            c.execute("UPDATE users SET role='admin' WHERE email=?", (admin,))
            user_id = c.execute('SELECT id FROM users WHERE email=?', (customer,)).fetchone()[0]
        self.login(admin, password)
        self.assertEqual(self.post('/admin/product', {
            'name': 'Test Coffee', 'description': 'Seasonal blend', 'price_cents': '250', 'stock': '3',
        })[0], 200)
        self.assertIn('Test Coffee', self.get('/?q=Test+Coffee')[1])
        self.assertEqual(self.post('/admin/coupon', {'code': 'TEST15', 'percent': '15'})[0], 200)
        self.assertEqual(self.post('/admin/user', {'id': user_id, 'role': 'user', 'credit_cents': '9001'})[0], 200)
        with app.db() as c:
            coupon_id = c.execute('SELECT id FROM coupons WHERE code=?', ('TEST15',)).fetchone()[0]
            self.assertEqual(c.execute('SELECT credit_cents FROM users WHERE id=?', (user_id,)).fetchone()[0], 9001)
        self.assertEqual(self.post('/admin/coupon', {'id': coupon_id, 'active': '0'})[0], 200)
        status, audit, _ = self.get('/admin/audit')
        self.assertEqual(status, 200)
        for event in ('admin_product_changed', 'admin_coupon_changed', 'admin_user_changed'):
            self.assertIn(event, audit)

    def test_catalogue_category_and_search_render_as_data(self):
        text = 'Café & "milk" <cream>'
        target = '/?' + urlencode({'category': 'coffee', 'q': text})
        status, page, headers = self.get(target)
        self.assertEqual(status, 200)
        self.assertIn('value="' + html.escape(text, quote=True) + '"', page)
        self.assertNotIn('value="' + text + '"', page)
        self.assertIn('class="filter active" href="/?category=coffee&q=', page)
        self.assertIn("script-src 'self'", headers['Content-Security-Policy'])
        unknown = self.get('/?category=unlisted')
        self.assertEqual(unknown[0], 200)
        self.assertIn('class="filter active" href="/?category=all#menu"', unknown[1])
        print(f'SECURE_EVIDENCE Catalogue category coffee and literal {text!r}: HTTP {status}, '
              f'escaped text and fixed link. Unknown category: HTTP {unknown[0]}, all-categories fallback.')

    def test_invalid_and_unknown_resource_id_paths_return_not_found(self):
        email, password = self.create_user('resource-paths@example.test')
        self.assertEqual(self.login(email, password)[0], 200)
        paths = ('/product/0', '/product/1000000001', '/product/archive/1',
                 '/order/0', '/order/1000000001', '/order/archive/1')
        statuses = [self.get(path)[0] for path in paths]
        self.assertEqual(statuses, [404] * len(paths))
        print(f'SECURE_EVIDENCE Out-of-range and extra-segment resource URLs: {list(zip(paths, statuses))}.')

    def test_session_rotation_removes_prior_sessions_on_login_and_logout(self):
        email, password = self.create_user('session-rotation@example.test')
        anonymous = next(cookie.value for cookie in self.jar if cookie.name == 'sid')
        self.assertEqual(self.login(email, password)[0], 200)
        customer = next(cookie.value for cookie in self.jar if cookie.name == 'sid')
        self.assertNotEqual(anonymous, customer)
        with app.db() as database:
            self.assertIsNone(database.execute('SELECT 1 FROM sessions WHERE id_hash=?',
                                               (app.token_hash(anonymous),)).fetchone())
        self.assertEqual(self.post('/logout', {})[0], 200)
        after_logout = next(cookie.value for cookie in self.jar if cookie.name == 'sid')
        self.assertNotEqual(customer, after_logout)
        with app.db() as database:
            old = database.execute('SELECT 1 FROM sessions WHERE id_hash=?',
                                   (app.token_hash(customer),)).fetchone()
            self.assertIsNone(old)
        status = self.get('/account')[0]
        self.assertEqual(status, 401)
        print(f'SECURE_EVIDENCE Session lifecycle: cookie rotated twice, both prior rows removed, '
              f'account after logout HTTP {status}.')

    def test_simultaneous_checkout_retries_return_one_receipt_and_charge_once(self):
        email, password = self.create_user('checkout-retry@example.test')
        self.assertEqual(self.login(email, password)[0], 200)
        self.assertEqual(self.post('/cart/add', {'product_id': '1', 'qty': '1'})[0], 200)
        status, checkout_page, _ = self.get('/checkout')
        self.assertEqual(status, 200)
        key = re.search(r'name="key" value="([^"]+)"', checkout_page).group(1)
        fields = {'key': key, 'csrf': self.csrf()}
        with app.db() as database:
            product = database.execute('SELECT price_cents,stock FROM products WHERE id=1').fetchone()
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            receipts = list(pool.map(lambda _: self.request('POST', '/checkout', fields), range(2)))
        statuses = [receipt[0] for receipt in receipts]
        self.assertEqual(statuses, [200, 200])
        self.assertEqual(receipts[0][1], receipts[1][1])
        with app.db() as database:
            purchased = database.execute('SELECT COUNT(*),SUM(total_cents) FROM orders JOIN users '
                                         'ON users.id=orders.user_id WHERE email=?', (email,)).fetchone()
            remaining = database.execute('SELECT credit_cents FROM users WHERE email=?', (email,)).fetchone()[0]
            stock = database.execute('SELECT stock FROM products WHERE id=1').fetchone()[0]
        self.assertEqual(tuple(purchased), (1, product['price_cents']))
        self.assertEqual(remaining, 10000 - product['price_cents'])
        self.assertEqual(stock, product['stock'] - 1)
        print(f'SECURE_EVIDENCE Simultaneous checkout retry: receipt statuses {statuses}, '
              f'orders {purchased[0]}, total cents {purchased[1]}, stock delta {stock - product["stock"]}.')

    def test_browser_passkey_parser_exhaustion_is_rejected_with_http_response(self):
        email, password = self.create_user('passkey-parser@example.test')
        self.assertEqual(self.login(email, password)[0], 200)
        self.assertEqual(self.post('/passkey/start', {'password': password})[0], 200)
        with patch.object(app.json, 'loads', side_effect=RecursionError):
            registration_status = self.post('/passkey/finish', {'credential': '{}'})[0]
        self.assertEqual(registration_status, 400)
        with app.db() as database:
            database.execute('INSERT INTO passkeys(credential_id,user_id,public_key,sign_count,created_at) '
                             'SELECT ?,id,?,0,0 FROM users WHERE email=?',
                             ('fixture', b'unused by this parser test', email))
        self.assertEqual(self.post('/passkey/auth/start', {})[0], 200)
        with patch.object(app.json, 'loads', side_effect=RecursionError):
            assertion_status = self.post('/passkey/auth/finish', {'credential': '{}'})[0]
        self.assertEqual(assertion_status, 403)
        self.assertEqual(self.get('/account')[0], 200)
        print(f'SECURE_EVIDENCE Injected JSON parser failure: registration HTTP {registration_status}, '
              f'assertion HTTP {assertion_status}. Existing account session still active.')
