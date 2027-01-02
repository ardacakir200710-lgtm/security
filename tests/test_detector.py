# Brute-force kuralının testleri.
import unittest
from datetime import datetime, timedelta

from detector import Detector, detect_attack, is_suspicious, mitre_for_event
from detector.rules import HTTP_RATE_THRESHOLD, HTTP_SERVER_ERROR_THRESHOLD
from parser import parse_line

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


class LoginHistoryTests(unittest.TestCase):
    def alerts(self, *logs, detector=None):
        detector = detector or Detector()
        for log in logs:
            detector.analyze(log)
        return [(alert["type"], alert["count"]) for alert in detector.rule_alerts]

    @staticmethod
    def slow(count, gap=1800):
        return [failed_login(index * gap) for index in range(count)]

    @staticmethod
    def invalid(*names, gap=600):
        return [failed_login(index * gap, event="invalid_user", username=name) for index, name in enumerate(names)]

    def test_slow_brute_force_needs_ten_failures_in_a_day(self):
        self.assertEqual(self.alerts(*self.slow(9)), [])
        self.assertEqual(self.alerts(*self.slow(12)), [("slow_brute_force", 12)])
        self.assertEqual(self.alerts(*self.slow(20, gap=3 * 3600)), [])

    def test_successful_login_means_real_user(self):
        success = failed_login(60, event="authentication_success")
        self.assertEqual(self.alerts(success, *self.slow(12)), [])
        self.assertEqual(self.alerts(success, *self.invalid("a", "b", "c")), [])
        # Başka adresin veya bir günden eski girişin etkisi yoktur.
        for other in ({**success, "ip": "5.6.7.8"}, failed_login(-90000, event="authentication_success")):
            self.assertEqual(self.alerts(other, *self.slow(10)), [("slow_brute_force", 10)])

    def test_fast_brute_force_is_not_reported_twice(self):
        self.assertEqual(self.alerts(*(failed_login(index) for index in range(20))), [])

    def test_enumeration_counts_distinct_names(self):
        self.assertEqual(self.alerts(*self.invalid("admin", "Admin", "admin", "test")), [])
        self.assertEqual(self.alerts(*self.invalid("admin", "test", "git")), [("account_enumeration", 3)])

    def test_remembered_logins_count_without_alerting(self):
        detector = Detector()
        for log in self.slow(9):
            detector.remember_login(log)
        self.assertEqual(detector.rule_alerts, [])
        self.assertEqual(self.alerts(failed_login(9 * 1800), detector=detector), [("slow_brute_force", 10)])


class ReverseDnsCorrelationTests(unittest.TestCase):
    IP = "187.141.143.180"
    DNS = (
        "reverse mapping checking getaddrinfo for customer-187-141-143-180-sta.uninet-ide.com.mx "
        "[187.141.143.180] failed - POSSIBLE BREAK-IN ATTEMPT!"
    )
    INVALID = "Invalid user admin from 187.141.143.180"
    FAILED = "Failed password for root from 187.141.143.180 port 22 ssh2"
    ACCEPTED = "Accepted password for bob from 187.141.143.180 port 22 ssh2"

    def analyze(self, *entries, detector=None):
        detector = detector or Detector()
        for second, message in entries:
            log = parse_line("ssh", f"Dec 10 10:{second // 60:02}:{second % 60:02} h sshd[1]: {message}")
            detector.analyze(log)
        return detector

    def assert_quiet(self, detector):
        self.assertEqual((detector.rule_alerts, dict(detector.brute_force_alarms)), ([], {}))

    def test_single_or_repeated_warning_is_quiet(self):
        detector = self.analyze(*((second, self.DNS) for second in range(30)))
        self.assert_quiet(detector)
        self.assertEqual(dict(detector.attack_types), {})
        self.assertFalse(is_suspicious("reverse_dns_mismatch"))
        self.assertEqual(mitre_for_event("reverse_dns_mismatch"), [])

    def test_suspicious_ssh_in_window_creates_one_low_alert_in_any_order(self):
        for entries in (
            [(0, self.DNS), (10, self.INVALID)],
            [(0, self.DNS), (60, self.FAILED)],
            [(0, self.FAILED), (10, self.DNS)],
            [(10, self.INVALID), (0, self.DNS)],
            [(0, self.DNS), (1, self.INVALID), (2, self.FAILED), (3, self.DNS), (4, self.FAILED)],
        ):
            with self.subTest(entries=entries):
                alert, = self.analyze(*entries).rule_alerts
                self.assertEqual((alert["type"], alert["severity"], alert["ip"]), ("ssh_reconnaissance", "low", self.IP))
                self.assertEqual([item["id"] for item in alert["mitre"]], ["T1595"])

    def test_auth_log_and_journald_lines_are_correlated(self):
        formats = {
            "auth": "Dec 10 10:00:{:02} h {}[1]: {}",
            "journal": "2026-12-10T10:00:{:02}.000000+00:00 h {}[1]: {}",
        }
        failed_pam = "pam_unix(sshd:auth): authentication failure; logname= rhost=187.141.143.180  user=root"
        for log_type, template in formats.items():
            for process in ("sshd", "sshd-session"):
                for suspicious in (self.INVALID, self.FAILED, failed_pam):
                    with self.subTest(log_type=log_type, process=process, message=suspicious):
                        detector = Detector()
                        dns = parse_line(log_type, template.format(0, process, self.DNS))
                        self.assertEqual((dns["event"], dns["level"], dns["ip"]), ("reverse_dns_mismatch", "INFO", self.IP))
                        self.assertTrue(dns["hostname"].endswith("uninet-ide.com.mx"))
                        detector.analyze(dns)
                        self.assert_quiet(detector)
                        detector.analyze(parse_line(log_type, template.format(5, process, suspicious)))
                        alert, = detector.rule_alerts
                        self.assertEqual((alert["type"], alert["severity"]), ("ssh_reconnaissance", "low"))
            # Başka bir programın aynı metni yazması SSH olayı sayılmaz.
            other = parse_line(log_type, template.format(0, "myapp", self.INVALID))
            self.assertIsNone(other["event"])

    def test_outside_window_other_ip_or_normal_events_are_quiet(self):
        for entries in (
            [(0, self.DNS), (61, self.INVALID)],
            [(0, self.FAILED), (61, self.DNS)],
            [(0, self.DNS), (5, self.ACCEPTED)],
            [(0, self.DNS), (5, "Invalid user admin from 1.2.3.4")],
        ):
            with self.subTest(entries=entries):
                self.assert_quiet(self.analyze(*entries))

    def test_brute_force_alarm_stays_critical(self):
        detector = self.analyze((0, self.DNS), *((second, self.FAILED) for second in range(1, 6)))
        self.assertEqual(detector.brute_force_alarms[("ssh", self.IP)]["severity"], "critical")
        self.assertEqual(len(detector.rule_alerts), 1)

    def test_reset_clears_correlation_state(self):
        detector = self.analyze((0, self.DNS))
        detector.reset_analysis_state()
        self.assertEqual(len(detector._ssh_signals), 0)
        self.assert_quiet(self.analyze((5, self.INVALID), detector=detector))


class FalsePositiveTests(unittest.TestCase):
    def analyze(self, count, event, **fields):
        detector = Detector()
        for index in range(count):
            values = {key: value(index) if callable(value) else value for key, value in fields.items()}
            detector.analyze({"service": "test", "event": event, "timestamp": START, "repeat": 1, **values})
        return detector.rule_alerts

    def test_plain_text_select_from_is_not_sql_injection(self):
        for uri, expected in (
            ("/select-seats-from-paris", 0), ("/search?q=select+shoes+from+italy", 0),
            ("/?q=select+*+from+users", 1), ("/?q=1+union+all+select+x", 1),
            ("/?id=1%27%3B+select+password+from+users", 1), ("/?q=select+id,name+from+users", 1),
        ):
            with self.subTest(uri=uri):
                self.assertEqual(len(self.analyze(1, "http_request", request_uri=uri)), expected)

    def test_single_http_errors_are_not_suspicious_but_bursts_are(self):
        for event in ("http_unauthorized", "forbidden_access", "http_internal_error", "http_unavailable"):
            self.assertFalse(is_suspicious(event))
        self.assertEqual(self.analyze(HTTP_SERVER_ERROR_THRESHOLD - 1, "http_unavailable", ip="1.2.3.4"), [])
        alert, = self.analyze(HTTP_SERVER_ERROR_THRESHOLD, "http_unavailable", ip="1.2.3.4")
        self.assertEqual((alert["type"], alert["ip"]), ("http_server_errors", None))

    def test_hdfs_warnings_need_a_burst(self):
        self.assertEqual(self.analyze(4, "hdfs_warning", ip="10.0.0.1"), [])
        self.assertEqual(self.analyze(5, "hdfs_warning", ip="10.0.0.1")[0]["type"], "hdfs_exception")

    def test_many_connections_to_one_target_are_not_a_scan(self):
        common = {"ip": "1.2.3.4", "destination_ip": "10.0.0.1"}
        self.assertEqual(self.analyze(200, "network_connection", destination_port=443, **common), [])
        self.assertEqual(
            self.analyze(100, "network_connection", destination_port=lambda index: index + 1, **common)[0]["type"],
            "network_scan",
        )

    def test_severity_depends_on_evidence(self):
        network = {"process_name": "app", "destination_ip": "203.0.113.8"}
        for count, event, fields, severity in (
            (1, "process_network_connection", {**network, "destination_known": False}, "low"),
            (1, "process_network_connection", {**network, "destination_reputation": "malicious"}, "high"),
            (30, "file_change", {"process_name": "make"}, "medium"),
            (1, "file_encrypted", {"process_name": "x"}, "critical"),
        ):
            with self.subTest(event=event, severity=severity):
                self.assertEqual(self.analyze(count, event, **fields)[0]["severity"], severity)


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
