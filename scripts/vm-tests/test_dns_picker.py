"""Check the visible success counts used by the signed guest assertion."""
import unittest
from dns_picker_cases import _observed_sample


class DNSPickerEvidenceTests(unittest.TestCase):
    def test_failure_requires_a_completed_round_and_no_success(self):
        for caption in ("查询失败 0/1 成功", "待测 0/3 成功", "查询失败 1/3 成功", "查询失败 0/11 成功"):
            self.assertIsNone(_observed_sample([{"text": caption}], healthy=False))
        sample = _observed_sample([{"text": "查询失败"}, {"text": "0 / 2 成功"}], healthy=False)
        self.assertEqual(sample["samples"], 2)

    def test_healthy_row_requires_measured_latency_and_a_valid_denominator(self):
        for caption in ("待测 3/3 成功", "120 ms 0/2 成功", "120 ms 4/3 成功"):
            self.assertIsNone(_observed_sample([{"text": caption}], healthy=True))
        sample = _observed_sample([{"text": "126 ms"}, {"text": "2/2 成功"}], healthy=True)
        self.assertEqual(sample, {"successes": 2, "samples": 2, "milliseconds": 126})
