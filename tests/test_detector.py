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

    def test_additional_rules_cover_web_network_egress_and_file_activity(self):
        detector = Detector()

        def send(event, second, **fields):
            detector.analyze({
                "service": "telemetry",
                "event": event,
                "timestamp": START + timedelta(seconds=second),
                "message": event,
                "repeat": 1,
                **fields,
            })

        for second in range(10):
            send("http_unauthorized", second, ip="198.51.100.10")
        for index in range(20):
            send(
                "http_not_found", index, ip="198.51.100.11",
                request_uri=f"/missing/{index}",
            )
        send(
            "http_request", 20, ip="198.51.100.12",
            request_uri="/?q=union%20select%20x",
        )
        send(
            "process_network_connection", 21, host="workstation-1",
            process_name="unknown-app", destination_ip="203.0.113.8",
            destination_known=False,
        )
        send(
            "http_exploit_attempt", 21, ip="198.51.100.15",
            message="WAF blocked request",
        )
        send(
            "network_egress", 22, host="server-1",
            bytes_sent=100 * 1024 * 1024,
        )
        for _ in range(100):
            send("network_connection", 0, ip="198.51.100.13")
        for _ in range(121):
            send("http_request", 0, ip="198.51.100.14")
        for second in range(30):
            send(
                "file_change", second, host="workstation-2",
                process_name="unknown-app",
            )

        self.assertEqual(
            {alert["type"] for alert in detector.rule_alerts},
            {
                "credential_attack",
                "web_scanning",
                "web_exploit_attempt",
                "possible_command_and_control",
                "possible_data_exfiltration",
                "network_scan",
                "http_flood",
                "possible_ransomware",
            },
        )
        self.assertEqual(detector.attack_types["web_exploit_attempt"], 2)


if __name__ == "__main__":
    unittest.main()
