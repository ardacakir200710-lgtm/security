# Brute-force kuralının testleri.
import unittest
from datetime import datetime, timedelta

from detector import Detector, detect_attack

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


class AttackDetectionTests(unittest.TestCase):
    def test_every_supported_log_type_has_an_attack_detector(self):
        cases = (
            ("ssh", "failed_login", "credential_attack"),
            ("apache", "forbidden_access", "unauthorized_access"),
            ("linux", "sudo_command", "privilege_escalation"),
            ("hdfs", "hdfs_exception", "distributed_service_disruption"),
            ("windows", "windows_access_denied", "unauthorized_access"),
            ("android", "android_fatal", "application_disruption"),
            ("bgl", "bgl_hardware_event", "hardware_integrity_attack"),
        )
        for service, event, expected in cases:
            with self.subTest(service=service):
                log = {"service": service, "event": event, "message": ""}
                self.assertEqual(detect_attack(log), expected)

    def test_detector_counts_detected_attack_types(self):
        detector = Detector()
        detector.analyze({
            "service": "android", "event": "android_fatal", "message": "",
            "level": "FATAL", "timestamp": START, "repeat": 2,
        })
        self.assertEqual(detector.attack_types["application_disruption"], 2)


if __name__ == "__main__":
    unittest.main()
