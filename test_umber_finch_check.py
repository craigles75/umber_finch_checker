import gzip
import io
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from umber_finch_check import scan


class CheckerTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def check(self, expected):
        output = io.StringIO()
        with redirect_stdout(output), redirect_stderr(output):
            result = scan([self.root], explicit=True)
        self.assertEqual(result, expected, output.getvalue())
        return output.getvalue()

    def test_markers(self):
        folder = self.root / '.nested'
        folder.mkdir()
        names = ['umber-finch.json', 'umber-finch-2.json', 'umber-finch-3.json',
                 'umber-finch.bin', 'umber-finch.backup']
        for name in names:
            (folder / name).touch()
        output = self.check(1)
        for name in names:
            self.assertIn(name, output)

    def test_logs(self):
        (self.root / 'main4.log').write_bytes(b'\xff\n[umber-finch] worker forked private')
        (self.root / 'main.log.1.gz').write_bytes(gzip.compress(b'UMBER-FINCH private'))
        output = self.check(1)
        self.assertIn('Worker startup text:', output)
        self.assertIn('main4.log:2', output)
        self.assertIn('main.log.1.gz:1', output)
        self.assertNotIn('private', output)

    def test_ignores_unrelated_data(self):
        (self.root / 'main.log').write_bytes(b'worker forked')
        (self.root / 'chat.json').write_bytes(b'umber-finch')
        (self.root / '000123.log').write_bytes(b'umber-finch')
        self.check(0)

    def test_bad_archive(self):
        (self.root / 'main.log.gz').write_bytes(b'invalid')
        self.assertIn('Incomplete', self.check(2))

    def test_missing_directory(self):
        self.root = self.root / 'missing'
        self.assertIn('Missing requested directory', self.check(2))
