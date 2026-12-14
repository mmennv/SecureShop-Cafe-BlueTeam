"""Read-only SQL semantics and transaction isolation on inert SQLite fixtures."""

from contextlib import closing
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest

from app import transaction


class SQLiteControlModels(unittest.TestCase):
    def record_result(self, topic, baseline, protected, scope):
        print('CONTROL_COMPARISON ' + json.dumps({
            'topic': topic,
            'case': self.id(),
            'naive_result': baseline,
            'secure_result': protected,
            'secure_http_status': None,
            'model_scope': scope,
        }, sort_keys=True))

    def test_bound_sql_value_stays_text_instead_of_evaluating(self):
        with closing(sqlite3.connect(':memory:')) as database:
            result, = database.execute('SELECT 20 + 22').fetchone()
            bound, = database.execute('SELECT ?', ('20 + 22',)).fetchone()
        self.assertEqual(result, 42)
        self.assertEqual(bound, '20 + 22')
        self.record_result(1, f'SQLite evaluated the fixed arithmetic expression to {result}.',
                           f'SQLite binding retained the literal text {bound!r}. '
                           'The mapped catalogue test independently checked literal search.',
                           'Fixed read-only statements on an empty database demonstrate syntax versus value. '
                           'No input is interpolated into SQL and no injection is executed by the model.')

    def test_checkout_transaction_blocks_a_competing_writer_and_hides_partial_state(self):
        original = (2, 'open')
        committed = (1, 'closed')
        intermediate = (committed[0], original[1])
        self.assertNotIn(intermediate, (original, committed))

        with TemporaryDirectory() as folder:
            location = Path(folder) / 'paper-ledger.sqlite'
            with (closing(sqlite3.connect(location, isolation_level=None)) as writer,
                  closing(sqlite3.connect(location, isolation_level=None, timeout=0)) as contender):
                writer.execute('CREATE TABLE paper_ledger(quantity INTEGER, status TEXT)')
                writer.execute('INSERT INTO paper_ledger VALUES(?, ?)', original)
                with transaction(writer):
                    writer.execute('UPDATE paper_ledger SET quantity=?', (committed[0],))
                    visible = contender.execute('SELECT * FROM paper_ledger').fetchone()
                    with self.assertRaises(sqlite3.OperationalError) as locked:
                        with transaction(contender):
                            self.fail('A competing writer entered while the first writer held the transaction.')
                    self.assertEqual(locked.exception.sqlite_errorcode, sqlite3.SQLITE_BUSY)
                    writer.execute('UPDATE paper_ledger SET status=?', (committed[1],))
                with transaction(contender):
                    final = contender.execute('SELECT * FROM paper_ledger').fetchone()

        self.assertEqual((visible, final), (original, committed))
        self.record_result(34, f'The paper state after changing just one field was {intermediate}.',
                           f'Separate reader saw {visible} before commit and {final} after commit. '
                           f'A competing writer received {locked.exception.sqlite_errorname} until commit.',
                           'A paper partial update is compared with the real transaction helper on a disposable table. '
                           'Named checkout tests separately validate concurrent application behavior.')
