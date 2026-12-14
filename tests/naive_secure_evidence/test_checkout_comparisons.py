"""Compare in-memory arithmetic with real fixture cart and checkout state."""

import json
import unittest

import app
from test_app import WebTestHelpers


class CheckoutComparisonTests(WebTestHelpers, unittest.TestCase):
    def record_comparison(self, topic, baseline, protected, status):
        print('CONTROL_COMPARISON ' + json.dumps({
            'topic': topic, 'case': self.id(),
            'naive_result': baseline, 'secure_result': protected, 'secure_http_status': status,
        }, sort_keys=True))

    def test_cart_quantity_is_bounded(self):
        quantity_entry = '101'
        parsed_quantity = int(quantity_entry)
        self.assertEqual(parsed_quantity, 101)

        account = self.create_user('comparison-quantity@example.test')
        self.assertEqual(self.login(*account)[0], 200)
        self.assertEqual(self.post('/cart/add', {'product_id': '1', 'qty': '1'})[0], 200)
        with app.db() as database:
            before = self.fixture_quantity(database, account[0])
        status, _, _ = self.post('/cart/update', {'product_id': '1', 'qty': quantity_entry})
        self.assertEqual(status, 400)
        with app.db() as database:
            after = self.fixture_quantity(database, account[0])
        self.assertEqual((before, after), (1, 1))
        self.record_comparison(29, f'Unbounded in-memory integer conversion returned {parsed_quantity}.',
                               f'The cart rejected the quantity. Stored quantity: {before} to {after}.', status)

    @staticmethod
    def fixture_quantity(database, email):
        return database.execute(
            'SELECT carts.qty FROM carts JOIN sessions ON carts.session_hash=sessions.id_hash '
            'JOIN users ON users.id=sessions.user_id WHERE users.email=? AND carts.product_id=1',
            (email,),
        ).fetchone()['qty']

    def test_checkout_preserves_balance_when_credit_is_insufficient(self):
        email, password = self.create_user('comparison-credit@example.test')
        with app.db() as database:
            database.execute('UPDATE users SET credit_cents=0 WHERE email=?', (email,))
            product = database.execute('SELECT price_cents, stock FROM products WHERE id=1').fetchone()
            balance_before, orders_before = self.fixture_credit(database, email)
        self.assertEqual((balance_before, orders_before), (0, 0))
        unchecked_balance = balance_before - product['price_cents']
        self.assertLess(unchecked_balance, 0)

        self.assertEqual(self.login(email, password)[0], 200)
        self.assertEqual(self.post('/cart/add', {'product_id': '1', 'qty': '1'})[0], 200)
        status, _, _ = self.checkout()
        self.assertEqual(status, 400)
        with app.db() as database:
            balance_after, orders_after = self.fixture_credit(database, email)
            stock_after = database.execute('SELECT stock FROM products WHERE id=1').fetchone()['stock']
        self.assertEqual((balance_after, orders_after, stock_after),
                         (balance_before, orders_before, product['stock']))
        self.record_comparison(33, f'Unchecked in-memory subtraction returned {unchecked_balance} cents.',
                               f'Checkout left balance {balance_after} cents and {orders_after} orders. '
                               f'Stock stayed {stock_after}.', status)

    def test_discount_above_supported_range_does_not_create_coupon(self):
        configured_percent = 91
        subtotal = 2500
        unchecked_discount = subtotal * configured_percent // 100
        self.assertGreater(unchecked_discount, subtotal * 90 // 100)

        email, password = self.create_user('comparison-discount@example.test')
        code = 'COMPARE-PERCENT'
        with app.db() as database:
            database.execute("UPDATE users SET role='admin' WHERE email=?", (email,))
            before = self.fixture_coupon_count(database, code)
        self.assertEqual(self.login(email, password)[0], 200)
        status, _, _ = self.post('/admin/coupon', {'code': code, 'percent': configured_percent})
        self.assertEqual(status, 400)
        with app.db() as database:
            after = self.fixture_coupon_count(database, code)
        self.assertEqual((before, after), (0, 0))
        self.record_comparison(31, f'Unchecked arithmetic applied {configured_percent}% to {subtotal} cents '
                               f'and produced a {unchecked_discount}-cent discount.',
                               f'The administration form rejected the percentage. Coupon count: {before} to {after}.',
                               status)

    @staticmethod
    def fixture_coupon_count(database, code):
        return database.execute('SELECT COUNT(*) FROM coupons WHERE code=?', (code,)).fetchone()[0]

    @staticmethod
    def fixture_credit(database, email):
        return tuple(database.execute(
            'SELECT credit_cents, (SELECT COUNT(*) FROM orders WHERE orders.user_id=users.id) '
            'FROM users WHERE email=?', (email,),
        ).fetchone())
