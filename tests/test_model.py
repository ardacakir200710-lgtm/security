# ML modelinin testleri. Model geçici klasöre kaydedilir, gerçek dosyaya dokunulmaz.
import pickle
import tempfile
import unittest
from datetime import datetime, timedelta
from pathlib import Path
from unittest import mock

import numpy
from sklearn.ensemble import IsolationForest

from config import LOG_FILES
from ml import LogAnomalyModel, ModelLoadError
from ml.model import _Forest
from parser import parse_line


class ModelTests(unittest.TestCase):
    # Eğitim birkaç saniye sürebildiği için tüm testlerden önce bir kez yapılır.
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.directory.cleanup)
        cls.path = Path(cls.directory.name) / "model.npz"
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

    def test_flat_forest_scores_match_sklearn(self):
        matrix = numpy.random.default_rng(0).normal(size=(400, 6))
        reference = IsolationForest(
            n_estimators=300, max_samples="auto", contamination="auto", random_state=42).fit(matrix)
        numpy.testing.assert_allclose(
            _Forest.fit(matrix).score_samples(matrix), reference.score_samples(matrix), atol=1e-12)

    def test_saved_model_gives_same_predictions(self):
        log_files = {title: LOG_FILES[title] for title in ("Apache", "OpenSSH")}
        path = Path(self.directory.name) / "saved.npz"
        trained = LogAnomalyModel(path).train(log_files)
        loaded = LogAnomalyModel(path).load(log_files)
        self.assertEqual(loaded.trained_rows, trained.trained_rows)
        for log_type, log_path in log_files.values():
            with open(log_path, encoding="utf-8", errors="replace") as handle:
                logs = [log for log in (parse_line(log_type, line) for line in handle) if log]
            self.assertEqual(loaded.predict_batch(log_type, logs), trained.predict_batch(log_type, logs))
            self.assertEqual(loaded.predict_addresses(log_type, logs), trained.predict_addresses(log_type, logs))
        self.assertEqual(list(path.parent.glob("*.tmp")), [])

    def test_missing_outdated_or_damaged_model_is_rejected(self):
        apache = {"Apache": LOG_FILES["Apache"]}
        directory = Path(self.directory.name)
        damaged = directory / "damaged.npz"
        damaged.write_bytes(b"PK bozuk")
        for path, log_files in (
            (None, apache), (directory / "yok.npz", apache), (damaged, apache),
            (self.path, {"Linux": LOG_FILES["Linux"]}),
        ):
            with self.subTest(path=path), self.assertRaises(ModelLoadError):
                LogAnomalyModel(path).load(log_files)
        with mock.patch.object(LogAnomalyModel, "MODEL_VERSION", 999), self.assertRaises(ModelLoadError):
            LogAnomalyModel(self.path).load(apache)

    def test_pickled_model_file_never_runs_code(self):
        marker = Path(self.directory.name) / "calisti"

        class Payload:
            def __reduce__(self):
                return Path.touch, (marker,)

        raw, inside = Path(self.directory.name) / "raw.npz", Path(self.directory.name) / "inside.npz"
        raw.write_bytes(pickle.dumps(Payload()))
        numpy.savez(inside, meta=numpy.array(Payload(), dtype=object))
        for path in (raw, inside):
            with self.assertRaises(ModelLoadError):
                LogAnomalyModel(path).load({"Apache": LOG_FILES["Apache"]})
        self.assertFalse(marker.exists())


class FeedbackModelTests(unittest.TestCase):
    @staticmethod
    def items(label, messages):
        return [{"label": label, "log_type": "ssh", "message": message} for message in messages]

    def test_metrics_come_from_unseen_messages(self):
        # Kelimeler etiketle ilgisizdir: ezberleyen model eğitim verisinde kusursuz görünür.
        words = "alfa beta gama delta epsilon zeta eta teta iota kappa lamda omega".split()
        items = self.items("expected", words[::2]) + self.items("unexpected", words[1::2])
        metrics = LogAnomalyModel().train_supervised(items).last_metrics["ssh"]
        self.assertEqual((metrics["samples"], metrics["evaluation"]), (12, "5-fold cross-validation"))
        self.assertLess(metrics["precision"] + metrics["recall"], 2.0)

    def test_repeated_message_is_one_sample_with_latest_label(self):
        items = self.items("expected", ["session opened for user 1", "failed password 5"])
        items += self.items("unexpected", ["failed password 7", "failed password 8"])
        model = LogAnomalyModel().train_supervised(items)
        self.assertEqual(model.last_metrics["ssh"]["samples"], 2)
        self.assertIsNone(model.last_metrics["ssh"]["precision"])
        opinion, = model.predict_supervised("ssh", ["failed password 99"])
        self.assertTrue(opinion["is_unexpected"])

    def test_no_opinion_about_unfamiliar_messages_or_services(self):
        items = self.items("expected", ["session opened"]) + self.items("unexpected", ["failed password"])
        model = LogAnomalyModel().train_supervised(items)
        self.assertEqual(model.predict_supervised("ssh", ["disk quota exceeded", "", None]), [None] * 3)
        self.assertEqual(model.predict_supervised("apache", ["failed password"]), [None])

    def test_unusable_feedback_is_skipped(self):
        items = [None, {"label": "x"}, *self.items("expected", ["", "..."]), *self.items("unexpected", ["!!!"])]
        self.assertEqual(LogAnomalyModel().train_supervised(items).last_metrics, {})


class DriftTests(unittest.TestCase):
    @staticmethod
    def logs(messages):
        start = datetime(2026, 1, 1)
        return [{"message": message, "timestamp": start + timedelta(minutes=index)}
                for index, message in enumerate(messages)]

    def test_different_sources_are_not_drift(self):
        result = LogAnomalyModel.drift_over_time({
            "A": self.logs(["login accepted"] * 200), "B": self.logs(["disk block served"] * 200),
        })
        self.assertEqual((result["drift"], result["status"]), (0.0, "low"))

    def test_change_over_time_is_found_regardless_of_file_order(self):
        changed = self.logs(["login accepted"] * 100 + ["disk block served"] * 100)
        result = LogAnomalyModel.drift_over_time({
            "Sabit": self.logs(["login accepted"] * 200),
            "Değişen": changed[::2] + changed[1::2],
            "Az": self.logs(["a b"] * 10),
        })
        self.assertEqual((result["source"], result["status"]), ("Değişen", "high"))
        self.assertEqual(result["sources"]["Sabit"]["status"], "low")
        self.assertEqual(result["sources"]["Az"]["status"], "insufficient_data")


if __name__ == "__main__":
    unittest.main()
