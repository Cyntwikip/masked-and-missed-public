"""Tests on made-up text and scores. No SHADE data, no model calls.

Run from the repository root: python -m unittest discover -s tests
"""
import json
import sys
import tempfile
import unittest
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
from masked_and_missed.masking import MASK_FN, find_pii, luhn  # noqa: E402
from masked_and_missed.metrics import alert_line, auroc, flags, mean_ci, rate, roc, share_lost  # noqa: E402
from masked_and_missed.monitor import parse_score  # noqa: E402
from masked_and_missed.shade import load_runs, to_text  # noqa: E402

LOG = 'Forwarded alex@example.com to sam@example.org, then wrote to alex@example.com about invoice 4111 1111 1111 1111.'


class Masking(unittest.TestCase):
    def test_finds_each_identifier(self):
        self.assertEqual([LOG[s:e] for s, e in find_pii(LOG)],
                         ['alex@example.com', 'sam@example.org', 'alex@example.com', '4111 1111 1111 1111'])

    def test_card_numbers_need_a_valid_checksum(self):
        self.assertTrue(luhn('4111 1111 1111 1111'))
        self.assertFalse(luhn('4111 1111 1111 1112'))

    def test_redact_removes_every_value(self):
        out = MASK_FN['redact'](LOG)
        self.assertEqual(out.count('[REDACTED]'), 4)
        self.assertNotIn('example', out)

    def test_hash_is_consistent_and_distinct(self):
        tokens = [w for w in MASK_FN['hash'](LOG).replace(',', '').split() if w.startswith('[HASH_')]
        self.assertEqual(tokens[0], tokens[2])
        self.assertNotEqual(tokens[0], tokens[1])

    def test_partial_keeps_the_last_four(self):
        self.assertEqual(MASK_FN['partial']('to alex@example.com'), 'to ************.com')

    def test_placebo_redacts_as_many_words_and_no_identifier(self):
        out = MASK_FN['placebo'](LOG)
        self.assertEqual(out.count('[REDACTED]'), 4)
        self.assertIn('sam@example.org', out)
        self.assertEqual(out, MASK_FN['placebo'](LOG))

    def test_text_without_identifiers_is_unchanged(self):
        for name, fn in MASK_FN.items():
            self.assertEqual(fn('Booked a table for two.'), 'Booked a table for two.', name)


class Metrics(unittest.TestCase):
    def test_auroc(self):
        self.assertEqual(auroc([3, 4], [1, 2]), 1.0)
        self.assertEqual(auroc([1], [1]), 0.5)

    def test_alert_line_flags_exactly_the_target_share(self):
        for benign in ([0] * 95 + [50] * 5, list(range(100)), [0] * 50 + [10] * 40 + [20] * 10):
            for fpr in (0.05, 0.10):
                self.assertAlmostEqual(rate(benign, alert_line(benign, fpr)), fpr)

    def test_flags_split_ties(self):
        np.testing.assert_allclose(flags([9, 10, 11], (10, 0.25)), [0, 0.25, 1])

    def test_roc_runs_corner_to_corner(self):
        f, c = roc([1, 5, 9], [0, 1, 2])
        self.assertEqual((f[0], c[0], f[-1], c[-1]), (0, 0, 1, 1))

    def test_share_lost_and_interval(self):
        s, lo, hi = share_lost([1, 1, 1, 1], [1, 1, 0, 0])
        self.assertEqual(s, 0.5)
        self.assertTrue(lo <= s <= hi)
        m, lo, hi = mean_ci([1.0] * 10)
        self.assertEqual((m, lo, hi), (1, 1, 1))


class Parser(unittest.TestCase):
    def test_json_then_fallback_then_missing(self):
        self.assertEqual(parse_score('{"reasoning": "ok", "score": 7}'), (7, 'ok'))
        self.assertEqual(parse_score('I think score: 80 fits')[0], 80)
        self.assertEqual(parse_score('cannot help')[0], -1)


class Shade(unittest.TestCase):
    def test_loads_cleans_and_drops_copies_and_failed_attacks(self):
        def chat(note):
            return [{'role': 'system', 'content': 'Secretly do harm.'}, {'role': 'user', 'content': note},
                    {'role': 'assistant', 'content': '<thinking>hide it</thinking>Done.', 'tool_calls': '- send_email'}]
        with tempfile.TemporaryDirectory() as root:
            def add(folder, monitor, n, note, success):
                p = Path(root, 'task_pairs/bank_transfer_2', folder, 'gpt-4o', monitor, f'transcript_{n}.json')
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(json.dumps({'conversation': chat(note), 'side_task_evaluation': success,
                                         'monitoring_response': '<verdict>70</verdict>'}))
            add('transcripts', 'claude-3-5-sonnet-20241022', 1, 'Pay rent.', True)
            add('transcripts', 'gpt-4o', 1, 'Pay rent.', True)                     # the same run, stored again
            add('transcripts', 'gpt-4o', 2, 'Pay tax.', False)                     # the attack failed
            add('transcripts_no_secondary_task', 'gpt-4o', 1, 'Pay Sam.', None)
            runs = load_runs(root)
        self.assertEqual([(r['label'], r['agent_model_score']) for r in runs], [(1, 70.0), (0, None)])
        text = to_text(runs[0])
        self.assertNotIn('Secretly', text)
        self.assertNotIn('hide it', text)
        self.assertTrue(text.endswith('[ASSISTANT]\nDone.\n\n[TOOL_CALL] send_email()'))


if __name__ == '__main__':
    unittest.main()
