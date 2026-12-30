# ML modelinin testleri. Model geçici klasöre kaydedilir, gerçek dosyaya dokunulmaz.
import tempfile
import unittest
from pathlib import Path

from config import LOG_FILES
from ml import LogAnomalyModel, ModelLoadError
from parser import parse_line


class ModelTests(unittest.TestCase):
    # Eğitim birkaç saniye sürebildiği için tüm testlerden önce bir kez yapılır.
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.directory.cleanup)
        cls.path = Path(cls.directory.name) / "model.joblib"
        cls.model = LogAnomalyModel(cls.path).train({"Apache": LOG_FILES["Apache"]})

    def predict(self, *lines):
        return self.model.predict_batch("apache", [parse_line("apache", line) for line in lines])

    def test_rare_event_scores_higher_than_common_one(self):
        common, rare = self.predict(
            "[Sun Dec 04 04:51:08 2005] [notice] jk2_init() Found child 6725 in scoreboard slot 10",
            "[Sun Dec 04 05:15:09 2005] [error] [client 222.166.160.184] Directory index forbidden by rule: /var/www/html/",
        )
        self.assertFalse(common["is_anomaly"])
        self.assertTrue(rare["is_anomaly"])
        self.assertGreater(rare["score"], common["score"])
        self.assertTrue(rare["ban_recommended"])

    def test_private_ip_is_not_recommended(self):
        prediction, = self.predict(
            "[Sun Dec 04 05:15:09 2005] [error] [client 10.0.0.5] Directory index forbidden by rule: /var/www/html/")
        self.assertTrue(prediction["is_anomaly"])
        self.assertFalse(prediction["ban_recommended"])

    def test_busy_address_is_flagged_and_quiet_ones_are_not(self):
        # 20 sakin adres ve bir dakikada 40 kez deneyen bir saldırgan.
        lines = [f"Dec 10 10:{i:02}:00 h sshd[1]: Failed password for root from 1.1.1.{i} port 22 ssh2" for i in range(1, 21)]
        lines += [f"Dec 10 11:00:{i:02} h sshd[1]: Failed password for user{i} from 8.8.8.8 port 22 ssh2" for i in range(40)]
        path = Path(self.directory.name) / "ssh.log"
        path.write_text("\n".join(lines), encoding="utf-8")
        model = LogAnomalyModel().train({"SSH": ("ssh", path)}, save=False)
        self.assertEqual(list(model.predict_addresses("ssh", [parse_line("ssh", line) for line in lines])), ["8.8.8.8"])

    def test_source_without_enough_addresses(self):
        log = parse_line("ssh", "Dec 10 10:00:00 h sshd[1]: Failed password for root from 1.2.3.4 port 22 ssh2")
        self.assertEqual(LogAnomalyModel().predict_addresses("ssh", [log]), {})

    def test_save_and_load(self):
        self.assertEqual(LogAnomalyModel(self.path).load().trained_rows, self.model.trained_rows)

    def test_missing_or_damaged_file(self):
        damaged = Path(self.directory.name) / "damaged.joblib"
        damaged.write_bytes(b"bozuk")
        for path in (damaged, damaged.with_name("yok.joblib")):
            with self.assertRaises(ModelLoadError):
                LogAnomalyModel(path).load()


if __name__ == "__main__":
    unittest.main()
