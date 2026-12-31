import copy
import json
import unittest

from check_visits import PAGE, RESULTS, verify


class PublishedVisits(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.page = PAGE.read_text(encoding='utf-8')
        cls.records = [json.loads(line) for line in RESULTS.read_text(encoding='utf-8').splitlines()]

    def test_release_tables(self):
        self.assertIn('../tools/bench/results/' + RESULTS.name, self.page)
        verify(self.page, self.records)

    def test_incomplete_or_inconsistent_visits(self):
        for rows in (self.records[1:], self.records + self.records[:1]):
            with self.assertRaises(ValueError):
                verify(self.page, rows)
        for change in (dict(version='latest'), dict(ops=0), dict(order='reverse'),
                       dict(seconds=0), dict(shed=1), dict(body='not public'), dict(p99_ms=0)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                verify(self.page, [dict(self.records[0], **change)] + self.records[1:])

    def test_errors_cannot_be_counted_as_successes(self):
        rows = copy.deepcopy(self.records)
        row = next(x for x in rows if x['errors'])
        row['ops'] += row['errors']
        row['errors'] = row['error_5xx'] = 0
        with self.assertRaises(ValueError):
            verify(self.page, rows)

    def test_published_cell_changed(self):
        changed = self.page.replace('| **Reused connection** | ', '| **Reused connection** | 0', 1)
        with self.assertRaises(ValueError):
            verify(changed, self.records)

    def test_one_current_dataset(self):
        with self.assertRaises(ValueError):
            verify(self.page + '\n[Older](../tools/bench/results/2026-12-20.jsonl)', self.records)

    def test_stage_claims_require_both_visits(self):
        rows = copy.deepcopy(self.records)
        row = next(x for x in rows if 'stages' in x and x['target'] == 'A')
        row['stages']['token_verify']['p50_ms'] = 5.0
        with self.assertRaisesRegex(ValueError, 'stage token_verify'):
            verify(self.page, rows)

    def test_timeout_is_not_a_server_error(self):
        rows = copy.deepcopy(self.records)
        row = next(x for x in rows if x['errors'] > x['error_5xx'])
        row['error_5xx'] += 1
        with self.assertRaises(ValueError):
            verify(self.page, rows)

    def test_refusals_cannot_move_between_providers(self):
        rows = copy.deepcopy(self.records)
        a = next(x for x in rows if x['shed'])
        b = next(x for x in rows if x['case'] == a['case'] and x['target'] != a['target'])
        a['shed'], b['shed'] = 0, a['shed']
        with self.assertRaises(ValueError):
            verify(self.page, rows)
