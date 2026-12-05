"""Unit tests. Synthetic tests always run; real-copy checks run when
SAGE_TEST_DIR points at a COPY of a company folder (never the live one).
Real-copy tests print only counts/totals, never record contents."""
import os, sys, unittest, datetime, struct, tempfile
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))
import sagegl, ddf, xlsx

class Guard(unittest.TestCase):
    def test_refuses_pii(self):
        for n in ('EMPLOYEE.DAT', 'PAYROLL.DAT', 'CUSTOMER.DAT', 'VENDOR.DAT', 'BANKREC.DAT', 'EMP_EARN.DAT', 'ADDRESS.DAT', 'TAXTABLE.DAT', 'LINEITEM.DAT'):
            with self.assertRaises(sagegl.Refused): sagegl.guard(n)
    def test_allows_gl(self):
        for n in ('CHART.DAT', 'jrnlhdr.dat', 'JRNLROW.DAT', 'COMPANY.DAT', 'FILE.DDF'): sagegl.guard(n)
    def test_empty_root(self):
        self.assertEqual(sagegl.list_companies(tempfile.mkdtemp()), [])
        self.assertEqual(sagegl.list_companies('/nonexistent'), [])

class Decode(unittest.TestCase):
    def test_types(self):
        self.assertEqual(ddf.decode(bytes([15, 3]) + struct.pack('<H', 2024), 3, 0, 4, 0), datetime.date(2024, 3, 15))
        self.assertEqual(ddf.decode(struct.pack('<d', -12.5), 2, 0, 8, 0), -12.5)
        self.assertEqual(ddf.decode(b'1000\x00  ', 0, 0, 7, 0), '1000')
        self.assertEqual(ddf.decode(struct.pack('<i', -7), 1, 0, 4, 0), -7)
    def test_xlsx(self):
        b = xlsx.build('t', ['a', 'b'], [[datetime.date(2024, 1, 1), 1.5]])
        self.assertTrue(b.startswith(b'PK'))

@unittest.skipUnless(os.environ.get('SAGE_TEST_DIR'), 'set SAGE_TEST_DIR to a COPY of a company folder')
class RealCopy(unittest.TestCase):
    @classmethod
    def setUpClass(cls): cls.co = sagegl.Company(os.environ['SAGE_TEST_DIR'])
    def test_files(self): self.assertTrue(all(self.co.files_present().values()), self.co.files_present())
    def test_record_counts_match_fcr(self):
        c = self.co.checks(); print('counts:', c)
        for t, v in c.items(): self.assertTrue(v and v['match'], (t, v))
    def test_chart_unique(self):
        ids = [a['account_id'] for a in self.co.chart()]
        self.assertTrue(ids); self.assertEqual(len(ids), len(set(ids)))
    def test_every_journal_entry_balances(self):
        by = {}
        for l in self.co.lines(): by[l['post_order']] = by.get(l['post_order'], 0) + l['amount']
        bad = [k for k, v in by.items() if abs(v) > 0.005]
        print('entries:', len(by), 'unbalanced:', len(bad)); self.assertFalse(bad)
    def test_lines_map_to_chart(self):
        ids = {a['account_id'] for a in self.co.chart()}
        miss = sum(1 for l in self.co.lines() if l['account_id'] not in ids)
        self.assertEqual(miss, 0)
    def test_trial_balance_ties(self):
        tb = self.co.trial_balance(datetime.date.today(), datetime.date(datetime.date.today().year, 1, 1))
        d, c = sum(r['debit'] for r in tb), sum(r['credit'] for r in tb)
        print('TB debits=credits:', abs(d - c) < 0.005); self.assertAlmostEqual(d, c, places=2)
    def test_expected_tb(self):
        """Optional: SAGE_EXPECT_TB=YYYY-MM-DD:total compares TB total to a Sage-printed TB."""
        e = os.environ.get('SAGE_EXPECT_TB')
        if not e: self.skipTest('no expected TB')
        dt, tot = e.split(':'); dt = datetime.date.fromisoformat(dt)
        tb = self.co.trial_balance(dt, dt.replace(month=1, day=1))
        self.assertAlmostEqual(sum(r['debit'] for r in tb), float(tot), places=2)

if __name__ == '__main__': unittest.main(verbosity=2)
