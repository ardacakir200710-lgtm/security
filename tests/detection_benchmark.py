"""Ban önerilerinin doğruluğunu, saldırganları önceden bilinen senaryolarda ölçer.

Tablo olarak görmek için: python -m tests.detection_benchmark
Senaryolar sentetiktir; sonuç gerçek trafikteki başarının garantisi değil, gerilemeyi
yakalamak için bir karşılaştırma ölçüsüdür.
"""

import random
import tempfile
from datetime import datetime, time, timedelta
from pathlib import Path

from tests.live_data import ingest
from web.analysis import AnalysisRunner
from web.telemetry import TelemetryStore

ATTACK_KINDS = ("hızlı brute-force", "yavaş brute-force", "kullanıcı adı taraması")
ATTACKERS_PER_KIND = 4


class _SilentBroker:
    def publish(self, *_, **__):
        pass


def build_scenario(seed, *, attacks=True):
    """(satırlar, {saldırgan IP: tür}) döndürür; aynı seed hep aynı senaryodur."""
    rng = random.Random(seed)
    start = datetime.combine(datetime.now().date() - timedelta(days=3), time())
    lines, attackers = [], {}

    def add(moment, message):
        lines.append((moment, f"{moment:%b %d %H:%M:%S} host sshd[{rng.randint(100, 9999)}]: {message}"))

    def login(moment, user, address):
        add(moment, f"Accepted password for {user} from {address} port {rng.randint(1024, 65000)} ssh2")

    def failure(moment, user, address):
        add(moment, f"Failed password for {user} from {address} port {rng.randint(1024, 65000)} ssh2")

    # Olağan kullanıcılar; girişlerin %4'ünden önce parola bir kez yanlış yazılır.
    addresses = [f"81.2.{index}.{rng.randint(1, 250)}" for index in range(40)]
    for _ in range(2000):
        moment = start + timedelta(seconds=rng.randint(60, 2 * 86400))
        address, user = rng.choice(addresses), rng.choice(("ali", "ayse", "deploy"))
        login(moment, user, address)
        if rng.random() < 0.04:
            failure(moment - timedelta(seconds=5), user, address)
    # Zor masumlar: her gün giriş yapan ama parolasını sık unutan kullanıcı, kullanıcı
    # adını iki kez yanlış yazan ve hiç giremeyip dokuzuncu denemede vazgeçen kişiler.
    for hour in range(0, 48, 3):
        login(start + timedelta(hours=hour), "mehmet", "81.3.0.1")
        failure(start + timedelta(hours=hour, minutes=40), "mehmet", "81.3.0.1")
    for index, name in enumerate(("aly", "alii")):
        add(start + timedelta(hours=5, minutes=index), f"Invalid user {name} from 81.3.0.2")
    for index in range(9):
        failure(start + timedelta(hours=6, minutes=5 * index), "veli", "81.3.0.3")

    for kind_index, kind in enumerate(ATTACK_KINDS if attacks else ()):
        for index in range(ATTACKERS_PER_KIND):
            address = f"45.{10 * (kind_index + 1)}.{index}.7"
            attackers[address] = kind
            moment = start + timedelta(seconds=rng.randint(3600, 86400))
            if kind == "hızlı brute-force":
                for attempt in range(rng.randint(8, 40)):
                    failure(moment + timedelta(seconds=attempt), "root", address)
            elif kind == "yavaş brute-force":
                for attempt in range(rng.randint(15, 40)):
                    failure(moment + timedelta(minutes=10 * attempt), "root", address)
            else:
                for name in rng.sample(("oracle", "admin", "test", "git", "ubuntu", "ftp"), rng.randint(3, 6)):
                    add(moment + timedelta(minutes=rng.randint(0, 180)), f"Invalid user {name} from {address}")
    return [line for _, line in sorted(lines)], attackers


def evaluate(seed, *, attacks=True):
    """Satırları gerçek akıştan geçirir; kural ve ML önerilerini gerçek saldırganlarla karşılaştırır."""
    lines, attackers = build_scenario(seed, attacks=attacks)
    with tempfile.TemporaryDirectory() as directory:
        database = Path(directory) / "telemetry.sqlite3"
        store = TelemetryStore(database)
        try:
            ingest(store, "ssh", lines)
            rule = {item["ip"] for item in store.findings()["ban_recommendations"]}
        finally:
            store.close()
        runner = AnalysisRunner(database, _SilentBroker())
        runner.try_start()
        runner.run()
    status = runner.status()
    if status["analysis_error"] or status["errors"]:
        raise RuntimeError(status["analysis_error"] or status["errors"])
    result = status["sources"]["OpenSSH"]
    return {
        "attackers": attackers, "rule": rule, "ml_ready": result["training"]["ready"],
        "ml": {item["ip"] for item in result["ban_recommendations"]},
    }


def main():
    print(f"{'Senaryo':<14}{'Yöntem':<8}{'Öneri':>6}{'Doğru':>7}{'Yanlış':>8}{'Kaçan':>7}")
    for name, seed, attacks in (("Saldırılı 1", 1, True), ("Saldırılı 2", 2, True), ("Saldırısız", 3, False)):
        result = evaluate(seed, attacks=attacks)
        actual = set(result["attackers"])
        for method in ("rule", "ml"):
            found = result[method]
            print(f"{name:<14}{'Kural' if method == 'rule' else 'ML':<8}{len(found):>6}"
                  f"{len(found & actual):>7}{len(found - actual):>8}{len(actual - found):>7}")


if __name__ == "__main__":
    main()
