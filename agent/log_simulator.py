"""Generate safe, realistic-looking server logs for local SOC development."""

import argparse
import math
import time
from datetime import datetime, timezone
from pathlib import Path

from config import LIVE_LOG_DIR, SIMULATED_LOG_FILES


def generate_normal_lines(now=None):
    now = now or datetime.now().astimezone()
    local_now = now.astimezone()
    syslog_time = local_now.strftime("%b %d %H:%M:%S")
    iso_time = local_now.isoformat(timespec="microseconds")
    pid = 1200 + now.second
    return {
        "OpenSSH": (
            f"{syslog_time} sentinel-lab sshd[{pid}]: "
            "Accepted publickey for demo from 192.0.2.10 port 54321 ssh2"
        ),
        "Apache": (
            f'192.0.2.21 - - [{local_now.strftime("%d/%b/%Y:%H:%M:%S %z")}] '
            '"GET /health HTTP/1.1" 200 128 "-" "SentinelLab/1.0"'
        ),
        "Linux": (
            f"{syslog_time} sentinel-lab kernel: "
            "eth0: link is up"
        ),
        "HDFS": (
            f"{local_now.strftime('%y%m%d %H%M%S')} {pid} INFO "
            "dfs.DataNode: Received block blk_1001 from 192.0.2.22"
        ),
        "Windows": (
            f"{local_now.strftime('%Y-%m-%d %H:%M:%S')}, Info "
            "ServiceControlManager Service entered running state"
        ),
        "Android": (
            f"{local_now.strftime('%m-%d %H:%M:%S')}.{local_now.microsecond // 1000:03d} "
            f"{pid} {pid + 1} I ActivityManager: Start proc demo.app"
        ),
        "BGL": (
            f"- {int(now.timestamp())} {local_now:%Y.%m.%d} R02-M1-N0-C:J12-U11 "
            f"{local_now:%Y-%m-%d-%H.%M.%S}.{local_now.microsecond:06d} "
            "R02-M1-N0-C:J12-U11 APPREADY KERNEL INFO Job completed normally"
        ),
        "auth.log": (
            f"{syslog_time} sentinel-lab sudo: demo : TTY=pts/0 ; "
            "PWD=/home/demo ; USER=root ; COMMAND=/usr/bin/id"
        ),
        "journald": (
            f"{iso_time} sentinel-lab systemd[1]: "
            "Started SentinelLab background worker."
        ),
    }


def generate_ddos_lines(now=None):
    now = now or datetime.now(timezone.utc)
    timestamp = now.astimezone().strftime("%d/%b/%Y:%H:%M:%S %z")
    for source_index in range(1, 11):
        source_ip = f"198.51.100.{source_index}"
        for _ in range(60):
            yield (
                f'{source_ip} - - [{timestamp}] '
                '"GET / HTTP/1.1" 200 512 "-" "SentinelDDoSTest/1.0"'
            )


class LiveLogSimulator:
    def __init__(self, output_dir=LIVE_LOG_DIR, interval=5.0):
        if not math.isfinite(interval) or interval <= 0:
            raise ValueError("Simülatör aralığı sıfırdan büyük olmalıdır")
        self.output_dir = Path(output_dir)
        self.interval = interval
        self.paths = {
            label: self.output_dir / path.name
            for label, (_, path) in SIMULATED_LOG_FILES.items()
        }

    def initialize(self):
        self.output_dir.mkdir(parents=True, exist_ok=True)
        for path in self.paths.values():
            path.touch(exist_ok=True)

    def write_cycle(self, now=None):
        self.initialize()
        lines = generate_normal_lines(now)
        for label, line in lines.items():
            with self.paths[label].open("a", encoding="utf-8") as log_file:
                log_file.write(line + "\n")

    def write_ddos_scenario(self, now=None):
        self.initialize()
        path = self.paths["Apache"]
        with path.open("a", encoding="utf-8") as log_file:
            for line in generate_ddos_lines(now):
                log_file.write(line + "\n")
        return path

    def run(self):
        self.initialize()
        while True:
            time.sleep(self.interval)
            self.write_cycle()


def make_argument_parser():
    parser = argparse.ArgumentParser(description="Sentinel local server log simulator")
    parser.add_argument("--output-dir", type=Path, default=LIVE_LOG_DIR)
    parser.add_argument("--interval", type=float, default=5.0)
    parser.add_argument("--once", action="store_true", help="Write one normal log cycle and exit")
    parser.add_argument(
        "--scenario",
        choices=("normal", "ddos"),
        default="normal",
        help="ddos appends 600 safe synthetic HTTP records for alert testing",
    )
    return parser


def main(argv=None):
    args = make_argument_parser().parse_args(argv)
    simulator = LiveLogSimulator(args.output_dir, args.interval)
    if args.scenario == "ddos":
        path = simulator.write_ddos_scenario()
        print(f"600 sentetik HTTP erişim kaydı eklendi: {path}")
    elif args.once:
        simulator.write_cycle()
        print(f"Bir normal log döngüsü yazıldı: {simulator.output_dir}")
    else:
        simulator.run()


if __name__ == "__main__":
    main()
