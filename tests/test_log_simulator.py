import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from agent.log_simulator import (
    LiveLogSimulator,
    generate_ddos_lines,
)
from agent.telemetry_agent import LogTailer
from config import SIMULATED_LOG_FILES
from detector import detect_attack, is_suspicious
from parser import parse_line


class LiveLogSimulatorTests(unittest.TestCase):
    def test_normal_cycle_writes_parseable_non_alerting_lines_for_every_source(self):
        now = datetime(2026, 12, 31, 12, 0, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as directory:
            simulator = LiveLogSimulator(Path(directory))
            simulator.initialize()
            tailers = {
                label: LogTailer(log_type, simulator.paths[label])
                for label, (log_type, _) in SIMULATED_LOG_FILES.items()
            }
            self.addCleanup(lambda: [tailer.close() for tailer in tailers.values()])
            for tailer in tailers.values():
                self.assertEqual(tailer.poll(), [])

            simulator.write_cycle(now)

            for label, (log_type, _) in SIMULATED_LOG_FILES.items():
                with self.subTest(source=label):
                    records = tailers[label].poll()
                    self.assertEqual(len(records), 1)
                    parsed = parse_line(log_type, records[0]["line"])
                    self.assertIsNotNone(parsed)
                    self.assertFalse(is_suspicious(parsed["event"]))
                    self.assertIsNone(detect_attack(parsed))

    def test_ddos_test_scenario_uses_reserved_sources_and_exact_volume(self):
        lines = list(generate_ddos_lines(datetime(
            2026, 12, 31, 12, 0, tzinfo=timezone.utc,
        )))
        self.assertEqual(len(lines), 600)
        self.assertEqual({line.split(" ", 1)[0] for line in lines}, {
            f"198.51.100.{index}" for index in range(1, 11)
        })
        self.assertTrue(all("SentinelDDoSTest/1.0" in line for line in lines))

    def test_simulator_requires_positive_interval(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(ValueError):
                LiveLogSimulator(directory, interval=0)


if __name__ == "__main__":
    unittest.main()
