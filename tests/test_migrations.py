import sqlite3
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import app


class MigrationTests(unittest.TestCase):
    def test_additive_upgrade_keeps_legacy_credit_session_order_and_recovery(self):
        with tempfile.TemporaryDirectory() as temp, patch.object(app, 'DB_FILE', Path(temp) / 'legacy.sqlite'):
            with sqlite3.connect(app.DB_FILE) as c:
                c.executescript("""
                    CREATE TABLE users(id INTEGER PRIMARY KEY, email TEXT, display_name TEXT,
                        password_hash TEXT, role TEXT, confirmed INTEGER, credit_cents INTEGER,
                        totp_secret TEXT, totp_last_step INTEGER);
                    CREATE TABLE sessions(id_hash TEXT PRIMARY KEY, user_id INTEGER, csrf TEXT,
                        expires_at INTEGER, pending_user_id INTEGER);
                    CREATE TABLE orders(id INTEGER PRIMARY KEY, user_id INTEGER,
                        total_cents INTEGER, discount_cents INTEGER, created_at INTEGER);
                    CREATE TABLE recovery_codes(user_id INTEGER, code_hash TEXT PRIMARY KEY);
                """)
                c.execute('INSERT INTO users VALUES(1,?,?,?,?,1,7501,?,-1)',
                          ('legacy@example.test', 'Legacy', 'fixture-only', 'user', 'TEST'))
                c.execute('INSERT INTO sessions VALUES(?,?,?,?,NULL)',
                          ('legacy-session-hash', 1, 'fixture-csrf', int(time.time()) + 900))
                c.execute('INSERT INTO orders VALUES(1,1,2499,0,?)', (int(time.time()),))
                c.execute('INSERT INTO recovery_codes VALUES(1,?)', (app.token_hash('A1B2-C3D4'),))
            app.init_db()
            app.init_db()
            with app.db() as c, app.transaction(c):
                self.assertEqual(c.execute('SELECT credit_cents FROM users').fetchone()[0], 7501)
                self.assertEqual(c.execute('SELECT id_hash FROM sessions').fetchone()[0], 'legacy-session-hash')
                self.assertIsNone(c.execute('SELECT pending_passkey_id FROM sessions').fetchone()[0])
                self.assertEqual(c.execute('SELECT total_cents,idempotency_key FROM orders').fetchone()[:], (2499, None))
                self.assertEqual(app.verify_mfa_code(c, 1, 'A1B2-C3D4'), (True, True, None))
                self.assertEqual(c.execute('SELECT COUNT(*) FROM saml_links').fetchone()[0], 0)
