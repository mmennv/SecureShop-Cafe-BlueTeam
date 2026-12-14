"""Create disposable customer and admin accounts with generated passwords.

Run from the project root with an explicit, unused SECURESHOP_DB path.
The passwords are printed once for the local demo.
"""
import os
import secrets
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))

import app


def seed():
    explicit_db = os.environ.get('SECURESHOP_DB')
    if not explicit_db or app.DB_FILE.name != 'demo.sqlite':
        raise SystemExit('Set SECURESHOP_DB to a new disposable path named demo.sqlite.')
    app.DB_FILE.parent.mkdir(parents=True, exist_ok=True)
    try:
        descriptor = os.open(app.DB_FILE, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError as exc:
        raise SystemExit('The selected demo database already exists.') from exc
    os.close(descriptor)
    os.environ.pop('SECURESHOP_ADMIN_EMAIL', None)
    os.environ.pop('SECURESHOP_ADMIN_PASSWORD', None)
    app.init_db()

    accounts = [
        ('alice@demo.test', 'Alice Demo', 'user'),
        ('bob@demo.test', 'Bob Demo', 'user'),
        ('admin@demo.test', 'Demo Admin', 'admin'),
    ]
    credentials = []
    with app.db() as connection, app.transaction(connection):
        for email, name, role in accounts:
            password = secrets.token_urlsafe(20)
            connection.execute(
                'INSERT INTO users(email,display_name,password_hash,role,confirmed,credit_cents) VALUES(?,?,?,?,1,10000)',
                (email, name, app.hash_password(password), role),
            )
            credentials.append((email, password))
        connection.execute('INSERT INTO coupons(code,percent_off) VALUES(?,10)', ('DEMO10',))
    for email, password in credentials:
        print(email, password)
    print('Public demo coupon: DEMO10')


if __name__ == '__main__':
    seed()
