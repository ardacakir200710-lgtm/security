# Ban önerisi doğruluğunun kalıcı ölçümü. Eşikler düşerse bir değişiklik tespiti bozmuştur.
import unittest

from tests.detection_benchmark import evaluate

SEEDS = (1, 2)
MIN_PRECISION = 0.95
MIN_RECALL = 0.90
MIN_ML_PRECISION = 0.80
# Saldırısız veride yalnızca "incele" düzeyinde kalabilecek en fazla ML işareti.
MAX_CLEAN_ML_REVIEWS = 2


class DetectionQualityTests(unittest.TestCase):
    def test_attackers_are_found_without_recommending_normal_users(self):
        actual, rule, ml = set(), set(), set()
        for seed in SEEDS:
            result = evaluate(seed)
            self.assertTrue(result["ml_ready"])
            actual |= {(seed, ip) for ip in result["attackers"]}
            rule |= {(seed, ip) for ip in result["rule"]}
            ml |= {(seed, ip) for ip in result["ml"]}
        self.assertGreaterEqual(len(rule & actual) / len(rule), MIN_PRECISION, rule - actual)
        self.assertGreaterEqual(len(rule & actual) / len(actual), MIN_RECALL, actual - rule)
        self.assertTrue(ml)
        self.assertGreaterEqual(len(ml & actual) / len(ml), MIN_ML_PRECISION, ml - actual)

    def test_traffic_without_attack_produces_no_ban_recommendation(self):
        result = evaluate(3, attacks=False)
        self.assertEqual(result["rule"], set())
        self.assertLessEqual(len(result["ml"]), MAX_CLEAN_ML_REVIEWS)


if __name__ == "__main__":
    unittest.main()
