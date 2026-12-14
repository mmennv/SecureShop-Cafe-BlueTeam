"""Manage persistent NameID bindings for a configured SecureShop IdP."""
import argparse

import app
from saml_security import Settings, valid_subject


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('link', 'unlink'))
    parser.add_argument('user_id', type=int, help='Existing customer ID from the café Admin panel')
    args = parser.parse_args()
    settings = Settings.from_environment(app.os.environ)
    if settings is None or not app.DB_FILE.is_file():
        parser.error('Configure SAML and initialize the explicit SecureShop database first.')
    if args.action == 'link':
        subject = input('Persistent NameID obtained from the trusted IdP administrator: ')
        if not valid_subject(subject):
            parser.error('Invalid persistent NameID.')
    with app.db() as connection, app.transaction(connection):
        if args.action == 'unlink':
            removed = connection.execute('DELETE FROM saml_links WHERE issuer=? AND user_id=?',
                                         (settings.issuer, args.user_id)).rowcount
            print('Binding removed.' if removed else 'No matching binding.')
            return
        user = connection.execute("SELECT id FROM users WHERE id=? AND role='user' AND confirmed=1",
                                  (args.user_id,)).fetchone()
        if not user:
            parser.error('Select an existing confirmed customer.')
        if not connection.execute('INSERT OR IGNORE INTO saml_links(issuer,subject,user_id) VALUES(?,?,?)',
                                  (settings.issuer, subject, args.user_id)).rowcount:
            parser.error('The subject or account already has a binding. Review it before replacing it.')
    print('Binding saved for the selected customer.')


if __name__ == '__main__':
    main()
