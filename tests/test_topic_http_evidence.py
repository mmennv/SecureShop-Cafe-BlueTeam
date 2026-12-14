"""Record scoped status and state checks on the protected application."""
import re
from concurrent.futures import ThreadPoolExecutor
from http.cookiejar import CookieJar
from threading import Barrier
import urllib.request
import unittest

import app
from test_app import WebTestHelpers


class TopicHttpEvidenceTests(WebTestHelpers, unittest.TestCase):
    def test_profile_write_without_csrf_leaves_profile_unchanged(self):
        email, password = self.create_user('profile-confirmation@example.test')
        self.assertEqual(self.login(email, password)[0], 200)
        result = self.post('/account', {'name': 'Updated fixture name'}, csrf=False)
        checked = self.http_check('POST', '/account', 'display name update without a form token', 403, result[0])
        with app.db() as database:
            row = database.execute('SELECT display_name FROM users WHERE email=?', (email,)).fetchone()
        self.assertEqual(row['display_name'], 'Alice')
        self.record_http([3], [checked], ['The existing profile display name stayed unchanged.'])

    def test_customer_profile_change_cannot_update_role_or_balance(self):
        email, password = self.create_user('limited-profile@example.test')
        self.assertEqual(self.login(email, password)[0], 200)
        result = self.post('/account', {'name': 'Fixture display name', 'role': 'admin', 'credit_cents': '40000'})
        write = self.http_check('POST', '/account', 'valid display name with unsupported role and balance fields',
                           200, result[0])
        denied = self.http_check('GET', '/admin', 'same customer session after profile save', 403, self.get('/admin')[0])
        with app.db() as database:
            row = database.execute('SELECT display_name,role,credit_cents FROM users WHERE email=?',
                                   (email,)).fetchone()
        self.assertEqual(tuple(row), ('Fixture display name', 'user', 10000))
        self.record_http([5, 6], [write, denied], ['Only the display name changed. Customer role and 10,000-cent balance stayed unchanged.'])

    def test_customer_history_stays_scoped_to_signed_in_owner(self):
        first = self.create_user('history-first@example.test')
        second = self.create_user('history-second@example.test')

        def purchase(account):
            self.assertEqual(self.login(*account)[0], 200)
            self.assertEqual(self.post('/cart/add', {'product_id': '1', 'qty': '1'})[0], 200)
            self.assertEqual(self.checkout()[0], 200)
            with app.db() as database:
                return database.execute('SELECT orders.id FROM orders JOIN users ON orders.user_id=users.id '
                                        'WHERE users.email=?', (account[0],)).fetchone()['id']

        other_order = purchase(first)
        self.assertEqual(self.post('/logout', {})[0], 200)
        own_order = purchase(second)
        history, page, _ = self.get('/orders')
        own_history = self.http_check('GET', '/orders', 'second customer order history', 200, history)
        links = [int(order_id) for order_id in re.findall(r'href="/order/([0-9]+)"', page)]
        self.assertEqual(links, [own_order])
        order = self.http_check('GET', '/order/{fixture-id}', 'receipt belongs to the first customer',
                           404, self.get(f'/order/{other_order}')[0])
        self.record_http([4, 35], [own_history, order], ['History contains exactly the active customer receipt.'])

    def test_admin_coupon_form_rejects_discounts_outside_supported_range(self):
        email, password = self.create_user('discount-fixture@example.test')
        with app.db() as database:
            database.execute("UPDATE users SET role='admin' WHERE email=?", (email,))
        self.assertEqual(self.login(email, password)[0], 200)
        checks = []
        for code, percent in (('BELOW-RANGE', 0), ('ABOVE-RANGE', 91)):
            status = self.post('/admin/coupon', {'code': code, 'percent': str(percent)})[0]
            checks.append(self.http_check('POST', '/admin/coupon', f'discount percentage {percent}', 400, status))
        with app.db() as database:
            count = database.execute('SELECT COUNT(*) FROM coupons WHERE code IN (?,?)',
                                     ('BELOW-RANGE', 'ABOVE-RANGE')).fetchone()[0]
        self.assertEqual(count, 0)
        self.record_http([31], checks, ['No out-of-range coupon row was created.'])

    def test_insufficient_credit_does_not_consume_coupon_or_change_cart_and_stock(self):
        email, password = self.create_user('no-credit-fixture@example.test')
        with app.db() as database:
            database.execute('UPDATE users SET credit_cents=0 WHERE email=?', (email,))
            database.execute('INSERT INTO coupons(code,percent_off) VALUES(?,?)', ('FIXTURE10', 10))
            user_id = database.execute('SELECT id FROM users WHERE email=?', (email,)).fetchone()[0]
            coupon_id = database.execute('SELECT id FROM coupons WHERE code=?', ('FIXTURE10',)).fetchone()[0]
            initial_stock = database.execute('SELECT stock FROM products WHERE id=1').fetchone()[0]
        self.assertEqual(self.login(email, password)[0], 200)
        self.assertEqual(self.post('/cart/add', {'product_id': '1', 'qty': '1'})[0], 200)
        status, body, _ = self.checkout({'coupon': 'FIXTURE10'})
        rejected = self.http_check('POST', '/checkout', 'one item and a valid 10% coupon with zero available cents',
                              400, status)
        self.assertIn('Insufficient store credit', body)
        with app.db() as database:
            counts = (
                database.execute('SELECT COUNT(*) FROM orders WHERE user_id=?', (user_id,)).fetchone()[0],
                database.execute('SELECT COUNT(*) FROM coupon_uses WHERE user_id=? AND coupon_id=?',
                                 (user_id, coupon_id)).fetchone()[0],
                database.execute('SELECT stock FROM products WHERE id=1').fetchone()[0],
                database.execute('SELECT credit_cents FROM users WHERE id=?', (user_id,)).fetchone()[0],
                database.execute('SELECT qty FROM carts JOIN sessions ON carts.session_hash=sessions.id_hash '
                                 'WHERE sessions.user_id=? AND carts.product_id=1', (user_id,)).fetchone()[0],
            )
        self.assertEqual(counts, (0, 0, initial_stock, 0, 1))
        self.record_http([30, 33], [rejected], ['Zero orders and coupon uses; stock, balance and cart quantity unchanged.'])

    def test_quantity_outside_limit_preserves_the_existing_cart_line(self):
        email, password = self.create_user('quantity-limit-fixture@example.test')
        self.assertEqual(self.login(email, password)[0], 200)
        self.assertEqual(self.post('/cart/add', {'product_id': '1', 'qty': '1'})[0], 200)
        status = self.post('/cart/update', {'product_id': '1', 'qty': '101'})[0]
        rejected = self.http_check('POST', '/cart/update', 'set quantity to 101', 400, status)
        with app.db() as database:
            cart = database.execute('SELECT qty FROM carts JOIN sessions ON carts.session_hash=sessions.id_hash '
                                    'JOIN users ON users.id=sessions.user_id WHERE users.email=? AND carts.product_id=1',
                                    (email,)).fetchone()
        self.assertEqual(cart['qty'], 1)
        self.record_http([29], [rejected], ['The existing cart quantity remained 1.'])

    def test_expired_customer_session_cannot_read_account(self):
        email, password = self.create_user('expiry-proof@example.test')
        self.assertEqual(self.login(email, password)[0], 200)
        old_cookie = next(cookie.value for cookie in self.jar if cookie.name == 'sid')
        with app.db() as database:
            updated = database.execute('UPDATE sessions SET expires_at=0 WHERE id_hash=?',
                                       (app.token_hash(old_cookie),)).rowcount
        self.assertEqual(updated, 1)
        status, _, headers = self.get('/account')
        rejected = self.http_check('GET', '/account', 'signed-in fixture after its session expires', 401, status)
        self.assertIn('HttpOnly', headers['Set-Cookie'])
        new_cookie = next(cookie.value for cookie in self.jar if cookie.name == 'sid')
        self.assertNotEqual(new_cookie, old_cookie)
        self.assertEqual(self.get('/account')[0], 401)
        with app.db() as database:
            balance = database.execute('SELECT credit_cents FROM users WHERE email=?', (email,)).fetchone()[0]
        self.assertEqual(balance, 10000)
        self.record_http([38], [rejected], ['A new anonymous session replaced the expired one. Account balance stayed unchanged.'])

    def test_concurrent_customers_cannot_both_buy_the_last_unit(self):
        requests = []
        for round_number in range(3):
            with app.db() as database:
                product_id = database.execute('INSERT INTO products(name,description,price_cents,stock) '
                                              'VALUES(?,?,?,?)',
                                              (f'Race fixture {round_number}', 'Transient verification item', 2500, 1)).lastrowid
            emails = []
            submissions = []
            for buyer in ('first', 'second'):
                account = self.create_user(f'stock-{buyer}-{round_number}@example.test')
                emails.append(account[0])
                self.jar = CookieJar()
                self.client = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar))
                self.assertEqual(self.login(*account)[0], 200)
                self.assertEqual(self.post('/cart/add', {'product_id': product_id, 'qty': 1})[0], 200)
                key = re.search(r'name="key" value="([^"]+)"', self.get('/checkout')[1]).group(1)
                submissions.append((self.client, {'key': key, 'csrf': self.csrf()}))

            barrier = Barrier(2, timeout=10)

            def confirm(submission):
                opener, data = submission
                barrier.wait()
                return self.request('POST', '/checkout', data, opener=opener)[0]

            with ThreadPoolExecutor(max_workers=2) as pool:
                accepted, refused = sorted(pool.map(confirm, submissions))
            requests.extend((
                self.http_check('POST', '/checkout', f'last-unit fixture round {round_number + 1}, accepted receipt', 200, accepted),
                self.http_check('POST', '/checkout', f'last-unit fixture round {round_number + 1}, stock rejection', 400, refused),
            ))
            with app.db() as database:
                stock = database.execute('SELECT stock FROM products WHERE id=?', (product_id,)).fetchone()[0]
                charges = database.execute('SELECT COUNT(*),SUM(orders.total_cents) FROM orders '
                                           'JOIN order_items ON order_items.order_id=orders.id '
                                           'WHERE order_items.product_id=?', (product_id,)).fetchone()
                balances = [row[0] for row in database.execute(
                    'SELECT credit_cents FROM users WHERE email IN (?,?) ORDER BY credit_cents', emails)]
            self.assertEqual(stock, 0)
            self.assertEqual(tuple(charges), (1, 2500))
            self.assertEqual(balances, [7500, 10000])
        self.record_http([43], requests, ['Each of three rounds sold exactly one item, kept stock at zero, '
                                         'debited one buyer 2,500 cents and left the other balance unchanged.'])
