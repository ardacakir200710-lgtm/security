# Ayrıştırıcı testleri: örnek satırlar verilir, çıkan alanlar beklenenle karşılaştırılır.
import unittest
from datetime import datetime, timedelta

from parser import parse_line
from parser.parser import _parse_syslog_timestamp

SSH = "Dec 10 10:00:00 host sshd[1]: "
LINUX = "Jun 14 15:16:01 combo "


class SshTests(unittest.TestCase):
    # Yalnızca testte belirtilen alanları karşılaştırır.
    def check(self, text, **expected):
        log = parse_line("ssh", SSH + text)
        self.assertEqual({key: log[key] for key in expected}, expected)

    def test_failed_password(self):
        self.check("Failed password for invalid user bob from 1.2.3.4 port 22 ssh2",
                   event="failed_login", ip="1.2.3.4", username="bob", port="22", repeat=1)

    def test_failed_password_ipv6(self):
        self.check("Failed password for root from 2001:db8::1 port 22 ssh2",
                   event="failed_login", ip="2001:db8::1")

    def test_username_cannot_spoof_source_ip(self):
        self.check("Failed password for invalid user x from 9.9.9.9 port 1 from 1.2.3.4 port 22 ssh2", ip="1.2.3.4")
        self.check("Invalid user x from 9.9.9.9 from 1.2.3.4", event="invalid_user", ip="1.2.3.4")

    def test_repeated_message(self):
        self.check("message repeated 5 times: [ Failed password for root from 1.2.3.4 port 22 ssh2]",
                   event="failed_login", ip="1.2.3.4", repeat=5)

    def test_pam_failure_is_separate_and_has_username(self):
        self.check("pam_unix(sshd:auth): authentication failure; logname= ruser= rhost=1.2.3.4  user=root",
                   event="pam_authentication_failures", ip="1.2.3.4", username="root")

    def test_reverse_dns_mismatch_is_informational(self):
        host = "customer-187-141-143-180-sta.uninet-ide.com.mx"
        reverse = "reverse mapping checking getaddrinfo for "
        for message, ip, hostname in (
            (f"{reverse}{host} [187.141.143.180] failed - POSSIBLE BREAK-IN ATTEMPT!", "187.141.143.180", host),
            (f"{reverse}{host} [187.141.143.180] failed.", "187.141.143.180", host),
            (f"{reverse}v6.example.com [2001:DB8:0::1] failed - POSSIBLE BREAK-IN ATTEMPT!", "2001:db8::1", "v6.example.com"),
            (f"{reverse}bad.example.com [999.1.1.1] failed - POSSIBLE BREAK-IN ATTEMPT!", None, "bad.example.com"),
            (f"{reverse}old.example.com failed - POSSIBLE BREAK-IN ATTEMPT!", None, "old.example.com"),
            ("Address 1.2.3.4 maps to ns.example.com, but this does not map back to the address - POSSIBLE BREAK-IN ATTEMPT!",
             "1.2.3.4", "ns.example.com"),
        ):
            with self.subTest(message=message):
                self.check(message, event="reverse_dns_mismatch", level="INFO", ip=ip,
                           hostname=hostname, username=None, remote_host=None)

    def test_disconnect(self):
        self.check("Received disconnect from 1.2.3.4: 11: Bye Bye [preauth]", event="connection_closed", ip="1.2.3.4")
        self.check("Disconnected from invalid user bob 1.2.3.4 port 22 [preauth]",
                   event="connection_closed", ip="1.2.3.4", username="bob", port="22")

    def test_disconnect_ipv6(self):
        self.check("Received disconnect from 2001:db8::1: 11: Bye Bye", event="connection_closed", ip="2001:db8::1")

    def test_message_excludes_timestamp(self):
        self.check("Server listening", message="Server listening", event="ssh_event")


class TimestampTests(unittest.TestCase):
    def test_year_is_inferred_from_reference_time(self):
        now = datetime(2027, 1, 5)
        self.assertEqual(_parse_syslog_timestamp("Dec 10 10:00:00", now=now).year, 2026)
        self.assertEqual(_parse_syslog_timestamp("Jan  4 10:00:00", now=now).year, 2027)

    def test_leap_day_uses_last_leap_year(self):
        self.assertEqual(_parse_syslog_timestamp("Feb 29 10:00:00", now=datetime(2026, 12, 30)).year, 2024)

    def test_configured_year(self):
        self.assertEqual(parse_line("linux", LINUX + "kernel: x")["timestamp"], datetime(2005, 6, 14, 15, 16, 1))

    def test_invalid_dates_are_unmatched(self):
        for log_type, line in (
            ("ssh", "Feb 31 10:00:00 host sshd[1]: x"),
            ("windows", "2016-13-28 04:30:30, Info  CBS  x"),
            ("apache", "[not a date] [error] x"),
            ("hdfs", "081399 203615 148 INFO dfs.X: y"),
        ):
            self.assertIsNone(parse_line(log_type, line), line)


class ApacheTests(unittest.TestCase):
    def test_process_number_is_not_http_status(self):
        log = parse_line("apache", "[Sun Dec 04 04:47:44 2005] [notice] jk2_init() Found child 404 in scoreboard slot 10")
        self.assertEqual(log["event"], "notice")

    def test_http_status_with_context(self):
        log = parse_line("apache", "[Sun Dec 04 04:47:44 2005] [error] backend returned status code 503")
        self.assertEqual(log["event"], "http_unavailable")

    def test_apache_24_format(self):
        prefix = "[Sun Dec 04 04:47:44.123456 2005] [authz_core:error] [pid 1] "
        log = parse_line("apache", prefix + "[client 1.2.3.4:55] AH01630: client denied by server configuration: /x")
        self.assertEqual((log["event"], log["ip"], log["port"], log["level"]), ("forbidden_access", "1.2.3.4", "55", "ERROR"))
        self.assertEqual(parse_line("apache", prefix + "[client 2001:db8::1:55] x")["ip"], "2001:db8::1")

    def test_access_log_extracts_uri_status_and_bytes(self):
        log = parse_line(
            "apache",
            '198.51.100.8 - - [30/Dec/2026:12:00:00 +0000] '
            '"GET /private HTTP/1.1" 403 128 "-" "test-agent"',
        )
        self.assertEqual(
            (log["event"], log["ip"], log["request_uri"], log["http_status"], log["response_bytes"]),
            ("forbidden_access", "198.51.100.8", "/private", 403, 128),
        )

    def test_normalized_json_lines_preserve_telemetry_fields(self):
        log = parse_line(
            "linux",
            '{"timestamp":"2026-12-30T12:00:00Z","event":"network_egress",'
            '"host":"server-1","bytes_sent":1024}',
        )
        self.assertEqual(
            (log["service"], log["event"], log["host"], log["bytes_sent"]),
            ("linux", "network_egress", "server-1", 1024),
        )


class LinuxTests(unittest.TestCase):
    def test_hostname_source_is_kept(self):
        log = parse_line("linux", LINUX + "sshd(pam_unix)[1]: authentication failure; ruser= rhost=Evil.example.net  user=root")
        self.assertEqual((log["ip"], log["remote_host"], log["username"]), (None, "evil.example.net", "root"))

    def test_sudo_command(self):
        log = parse_line("linux", LINUX + "sudo: bob : TTY=pts/0 ; USER=root ; COMMAND=/bin/sh")
        self.assertEqual((log["event"], log["username"]), ("sudo_command", "bob"))

    def test_auth_log_uses_current_year_instead_of_sample_log_year(self):
        log = parse_line(
            "auth",
            "Dec 31 14:00:00 host sshd[100]: "
            "Accepted publickey for demo from 192.0.2.10 port 54321 ssh2",
        )
        self.assertEqual((log["service"], log["event"], log["ip"]), (
            "linux", "authentication_success", "192.0.2.10",
        ))
        # Yıl, bugünün tarihine göre bu yıl ya da geçen yıldır; örnek logun yılı (2005) değildir.
        self.assertIn(log["timestamp"].year, (datetime.now().year - 1, datetime.now().year))

    def test_live_linux_line_does_not_use_sample_log_year(self):
        line = LINUX + "sudo: bob : TTY=pts/0 ; USER=root ; COMMAND=/bin/sh"
        self.assertEqual(parse_line("linux", line)["timestamp"].year, 2005)
        self.assertGreaterEqual(parse_line("linux", line, live=True)["timestamp"].year, datetime.now().year - 1)

    def test_journalctl_short_iso_authentication_failure(self):
        log = parse_line(
            "journal",
            "2026-12-31T14:00:00.123456+03:00 host sshd[100]: "
            "Failed password for demo from 198.51.100.10 port 54321 ssh2",
        )
        self.assertEqual(
            (log["service"], log["event"], log["ip"], log["component"]),
            ("journal", "failed_login", "198.51.100.10", "sshd"),
        )


class OtherSourceTests(unittest.TestCase):
    def test_windows_version_is_not_ip(self):
        log = parse_line("windows", "2016-09-28 04:30:30, Info  CBS  Package~~6.1.1.0 (wcp.dll version 0.0.0.6)")
        self.assertIsNone(log["ip"])

    def test_windows_address(self):
        log = parse_line("windows", "2016-09-28 04:30:30, Info  SEC  Audit Failure Source Network Address: 1.2.3.4")
        self.assertEqual((log["event"], log["ip"]), ("windows_audit_failure", "1.2.3.4"))

    def test_hdfs_warn_is_warning(self):
        log = parse_line("hdfs", "081109 203615 148 WARN dfs.DataNode: 10.0.0.1:50010:Got exception while serving blk_1")
        self.assertEqual((log["level"], log["ip"], log["port"]), ("WARNING", "10.0.0.1", "50010"))

    def test_unknown_type(self):
        self.assertIsNone(parse_line("yok", "x"))


class AndroidAndBglTests(unittest.TestCase):
    def test_android(self):
        log = parse_line("android", "03-17 16:13:38.811  1702  2395 E WindowManager: fatal exception")
        self.assertEqual(
            (log["service"], log["timestamp"], log["level"], log["event"], log["component"]),
            ("android", datetime(log["timestamp"].year, 3, 17, 16, 13, 38, 811000), "ERROR", "android_fatal", "WindowManager"),
        )

    def test_android_date_is_never_in_the_future(self):
        tomorrow = datetime.now() + timedelta(days=2)
        log = parse_line("android", f"{tomorrow:%m-%d} 16:13:38.811  1702  2395 I Wifi: x")
        self.assertLess(log["timestamp"], datetime.now())

    def test_benign_words_do_not_become_alert_events(self):
        android = "03-17 16:13:38.811  1702  2395 "
        bgl = "- 1117838570 2005.06.03 R02 2005-06-03-15.42.50.675872 R02 RAS KERNEL "
        windows = "2016-09-28 04:30:30, "
        for log_type, line, event in (
            ("android", android + "I Wifi: mWifiDisplayScanRequested=false", "android_info"),
            ("android", android + "I ActivityManager: ANR in com.example", "android_error"),
            ("android", android + "W ActivityManager: Permission Denial: opening provider", "android_access_denied"),
            ("bgl", bgl + "INFO 5 floating point alignment exceptions", "bgl_event"),
            ("bgl", bgl + "INFO uncorrectable parity error", "bgl_hardware_event"),
            ("bgl", bgl + "ERROR parity error corrected", "bgl_hardware_event"),
            ("windows", windows + "Info  CBS  Completed with 0 errors", "windows_info"),
            ("windows", windows + "Error  CBS  Failed to start", "windows_error"),
            ("windows", windows + "Info  SEC  An account failed to log on", "windows_audit_failure"),
            ("hdfs", "081109 203615 148 WARN dfs.DataNode: 10.0.0.1:50010:Got exception while serving blk_1", "hdfs_warning"),
        ):
            with self.subTest(line=line):
                self.assertEqual(parse_line(log_type, line)["event"], event)

    def test_bgl(self):
        log = parse_line(
            "bgl",
            "- 1117838570 2005.06.03 R02-M1-N0-C:J12-U11 "
            "2005-06-03-15.42.50.675872 R02-M1-N0-C:J12-U11 RAS KERNEL INFO "
            "instruction cache parity error corrected",
        )
        self.assertEqual(
            (log["service"], log["timestamp"], log["level"], log["event"], log["component"]),
            ("bgl", datetime(2005, 6, 3, 15, 42, 50, 675872), "INFO", "bgl_event", "RAS KERNEL"),
        )


if __name__ == "__main__":
    unittest.main()
