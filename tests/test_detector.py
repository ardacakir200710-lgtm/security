# Brute-force kuralının testleri.
import unittest
from datetime import datetime, timedelta

from detector import Detector, detect_attack
from detector.rules import HTTP_RATE_THRESHOLD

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
            ("hdfs", "hdfs_exception", "distributed_service_disruption"),
            ("windows", "windows_access_denied", "unauthorized_access"),
            ("android", "android_fatal", "application_disruption"),
            ("bgl", "bgl_hardware_event", "hardware_integrity_attack"),
        )
        for service, event, expected in cases:
            with self.subTest(service=service):
                log = {"service": service, "event": event, "message": ""}
                self.assertEqual(detect_attack(log), expected)

    def test_normal_sudo_audit_event_is_not_classified_as_an_attack(self):
        log = {
            "service": "linux",
            "event": "sudo_command",
            "message": "demo : TTY=pts/0 ; COMMAND=/usr/bin/id",
            "level": "INFO",
            "timestamp": START,
            "repeat": 1,
        }
        detector = Detector()

        detector.analyze(log)

        self.assertIsNone(detect_attack(log))
        self.assertNotIn("privilege_escalation", detector.attack_types)

    def test_detector_counts_detected_attack_types(self):
        detector = Detector()
        detector.analyze({
            "service": "android", "event": "android_fatal", "message": "",
            "level": "FATAL", "timestamp": START, "repeat": 2,
        })
        self.assertEqual(detector.attack_types["application_disruption"], 2)

    def test_distributed_http_burst_requires_volume_and_distinct_sources(self):
        detector = Detector()
        single_source_detector = Detector()

        def send(target_detector, source):
            target_detector.analyze({
                "service": "apache",
                "event": "http_request",
                "ip": source,
                "host": "web-server",
                "timestamp": START,
                "repeat": 1,
            })

        for source_index in range(1, 11):
            for _ in range(59):
                send(detector, f"198.51.100.{source_index}")

        self.assertNotIn(
            "possible_ddos", {alert["type"] for alert in detector.rule_alerts},
        )

        for source_index in range(1, 11):
            send(detector, f"198.51.100.{source_index}")

        alert = next(
            alert for alert in detector.rule_alerts
            if alert["type"] == "possible_ddos"
        )
        self.assertEqual(alert["count"], 600)
        self.assertIsNone(alert["ip"])
        self.assertEqual(alert["remote_host"], "web-server")
        self.assertIn("10 farklı kaynaktan", alert["message"])
        self.assertEqual(alert["mitre"][0]["id"], "T1499")

        for source_index in range(1, 10):
            for _ in range(67):
                send(single_source_detector, f"203.0.113.{source_index}")
        self.assertNotIn(
            "possible_ddos",
            {alert["type"] for alert in single_source_detector.rule_alerts},
        )

        incidental_source_detector = Detector()
        for source_index in range(1, 10):
            for _ in range(67):
                send(incidental_source_detector, f"203.0.113.{source_index}")
        send(incidental_source_detector, "203.0.113.10")
        self.assertNotIn(
            "possible_ddos",
            {alert["type"] for alert in incidental_source_detector.rule_alerts},
        )

    def test_out_of_order_http_events_do_not_count_future_requests(self):
        detector = Detector()
        requests = [
            {
                "service": "apache",
                "event": "http_request",
                "ip": f"198.51.100.{source_index}",
                "host": "web-server",
                "timestamp": START + timedelta(seconds=second),
                "repeat": 1,
            }
            for second in range(60)
            for source_index in range(1, 11)
        ]

        for request in reversed(requests):
            detector.analyze(request)

        self.assertNotIn(
            "possible_ddos", {alert["type"] for alert in detector.rule_alerts},
        )

        detector.analyze({
            **requests[0],
            "timestamp": START + timedelta(seconds=60),
        })
        self.assertIn(
            "possible_ddos", {alert["type"] for alert in detector.rule_alerts},
        )

    def test_http_flood_counts_are_isolated_per_target_host(self):
        detector = Detector()
        for index in range(60):
            for host in ("web-a", "web-b"):
                detector.analyze({
                    "service": "apache",
                    "event": "http_request",
                    "ip": "198.51.100.20",
                    "host": host,
                    "timestamp": START + timedelta(seconds=index),
                    "repeat": 1,
                })

        self.assertNotIn(
            "http_flood", {alert["type"] for alert in detector.rule_alerts},
        )

    def test_http_flood_does_not_combine_distinct_paths_from_one_client(self):
        detector = Detector()
        for index in range(HTTP_RATE_THRESHOLD):
            detector.analyze({
                "service": "apache",
                "event": "http_request",
                "ip": "198.51.100.20",
                "host": "web-server",
                "request_uri": f"/page/{index}",
                "timestamp": START + timedelta(seconds=index // 2),
                "repeat": 1,
            })

        self.assertNotIn(
            "http_flood", {alert["type"] for alert in detector.rule_alerts},
        )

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
