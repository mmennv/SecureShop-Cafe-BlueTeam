"""Static matching fixtures. These source strings are never executed."""


def parameterized(connection, name):
    # ok: secureshop-python-fstring-sql
    return connection.execute('SELECT name FROM products WHERE name = ?', (name,))


def scanner_positive_fixture(connection, name):
    statement = f'SELECT name FROM products WHERE name = {name}'
    # ruleid: secureshop-python-fstring-sql
    return connection.execute(statement)


def scanner_direct_match(connection, name):
    # ruleid: secureshop-python-fstring-sql
    return connection.execute(f'SELECT name FROM products WHERE name = {name}')
