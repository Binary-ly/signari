"""The release gate must check what readers see, even when older data still passes."""
import copy
import hashlib
import json
import unittest

import check_comparison
from check_visits import HERE, PAGE, RESULTS


def performance_evidence(manifest, page, results, data):
    claim, = (c for c in manifest['claims'] if c['id'] == 'G5.2')
    document, = (e for e in claim['evidence'] if e['kind'] == 'document')
    if (document['path'] != 'tools/bench/results/' + results.name or
            page.count('](../' + document['path'] + ')') != 1 or
            hashlib.sha256(data).hexdigest() != document['sha256']):
        raise ValueError('G5.2 must pin the measurements linked by the current comparison')
    if claim.get('needs'):
        return
    # If the proof is declared complete, validate the actual download
    # against the five releases shown on the page, not a separate archive.
    header = next(line for line in page.splitlines() if line.startswith('| Feature |'))
    versions = [cell.split()[-1] for cell in header.split('|')[2:-1]]
    try:
        check_comparison.validate([json.loads(line) for line in data.splitlines()], versions, services=True)
    except ValueError as err:
        raise ValueError('current evidence does not meet the five-round release gate') from err


class ComparisonEvidence(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.manifest = json.loads((HERE.parents[1] / 'release/v1.json').read_bytes())
        cls.page = PAGE.read_text()
        cls.data = RESULTS.read_bytes()

    def test_current_evidence(self):
        performance_evidence(self.manifest, self.page, RESULTS, self.data)

    def test_cannot_substitute_a_different_archive(self):
        for page, data in [(self.page.replace(RESULTS.name, 'other.jsonl'), self.data),
                           (self.page, self.data + b' ')]:
            with self.assertRaisesRegex(ValueError, 'must pin'):
                performance_evidence(self.manifest, page, RESULTS, data)

    def test_cannot_mark_two_visits_complete(self):
        manifest = copy.deepcopy(self.manifest)
        next(c for c in manifest['claims'] if c['id'] == 'G5.2').pop('needs', None)
        with self.assertRaisesRegex(ValueError, 'five-round'):
            performance_evidence(manifest, self.page, RESULTS, self.data)
