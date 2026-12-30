# Brute-force kuralının testleri.
import unittest
from datetime import datetime, timedelta

from detector import Detector

START = datetime(2026, 1, 1)
KEY = ("ssh", "1.2.3.4")


# Başlangıçtan verilen saniye kadar sonra olmuş, örnek bir başarısız giriş kaydı üretir.
def failed_login(seconds, **overrides):
    return {
        "service": "ssh", "ip": "1.2.3.4", "remote_host": None, "event": "failed_login",
        "level": "WARNING", "timestamp": START + timedelta(seconds=seconds), "repeat": 1, **overrides,
    }


class BruteForceTests(unittest.TestCase):
    def analyze(self, *logs):
        detector = Detector()
        for log in logs:
            detector.analyze(log)
        return detector.brute_force_alarms

    def test_threshold(self):
        self.assertEqual(self.analyze(*(failed_login(i) for i in range(4))), {})
        self.assertIn(KEY, self.analyze(*(failed_login(i) for i in range(5))))

    def test_slow_attempts_do_not_alarm(self):
        self.assertEqual(self.analyze(*(failed_login(i * 20) for i in range(20))), {})

    def test_out_of_order_lines(self):
        self.assertIn(KEY, self.analyze(*(failed_login(i) for i in (3, 1, 4, 0, 5))))

    def test_alarm_keeps_peak_count(self):
        self.assertEqual(self.analyze(*(failed_login(i) for i in range(12)))[KEY]["attempts"], 12)

    def test_repeated_line_counts_every_attempt(self):
        self.assertIn(KEY, self.analyze(failed_login(0, repeat=5)))

    def test_pam_line_does_not_double_count(self):
        logs = [log for i in range(3) for log in (failed_login(i), failed_login(i, event="pam_authentication_failures"))]
        self.assertEqual(self.analyze(*logs), {})

    def test_hostname_source(self):
        logs = (failed_login(i, ip=None, remote_host="evil.example") for i in range(5))
        self.assertIn(("ssh", "evil.example"), self.analyze(*logs))


if __name__ == "__main__":
    unittest.main()
