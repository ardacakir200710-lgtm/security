# ML modelinin testleri. Model geçici klasöre kaydedilir, gerçek dosyaya dokunulmaz.
import pickle
import tempfile
import unittest
from datetime import datetime, timedelta
from pathlib import Path
from unittest import mock

import numpy
from sklearn.ensemble import IsolationForest

from ml import LogAnomalyModel, ModelLoadError, training_progress
from ml.model import _Forest
from parser import parse_line
from tests.live_data import START, apache_lines, parsed, ssh_lines


class ModelTests(unittest.TestCase):
    # Eğitim birkaç saniye sürebildiği için tüm testlerden önce bir kez yapılır.
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.directory.cleanup)
        cls.path = Path(cls.directory.name) / "model.npz"
        cls.apache = {"Apache": parsed("apache", apache_lines())}
        cls.model = LogAnomalyModel(cls.path).train(cls.apache)

    def predict(self, *lines):
        return self.model.predict_batch("Apache", [parse_line("apache", line) for line in lines])

    def test_rare_event_scores_higher_than_common_one(self):
        common, rare = self.predict(
            "[Wed Dec 30 08:51:08 2026] [notice] jk2_init() Found child 6725 in scoreboard slot 10",
            "[Wed Dec 30 09:40:00 2026] [error] [client 222.166.160.184] Directory index forbidden by rule: /var/www/html/",
        )
        self.assertFalse(common["is_anomaly"])
        self.assertTrue(rare["is_anomaly"])
        self.assertGreater(rare["score"], common["score"])
        self.assertTrue(rare["ban_recommended"])

    def test_private_ip_is_not_recommended(self):
        prediction, = self.predict(
            "[Wed Dec 30 09:40:00 2026] [error] [client 10.0.0.5] Directory index forbidden by rule: /var/www/html/")
        self.assertTrue(prediction["is_anomaly"])
        self.assertFalse(prediction["ban_recommended"])

    def test_busy_address_is_flagged_and_quiet_ones_are_not(self):
        # 20 sakin adres, olağan girişler ve bir dakikada 40 kez deneyen bir saldırgan.
        lines = [f"Dec 30 10:{i:02}:00 h sshd[1]: Failed password for root from 1.1.1.{i} port 22 ssh2" for i in range(1, 21)]
        lines += [f"Dec 30 11:00:{i:02} h sshd[1]: Failed password for user{i} from 8.8.8.8 port 22 ssh2" for i in range(40)]
        logs = parsed("ssh", lines + ssh_lines()[:-1])
        model = LogAnomalyModel().train({"SSH": logs})
        self.assertEqual(list(model.predict_addresses("SSH", logs)), ["8.8.8.8"])

    def test_source_with_too_little_data_gets_no_model(self):
        lines = ssh_lines()
        few = parsed("ssh", lines[-400:])
        # Kayıt sayısı yeterli ama hepsi birkaç dakikada yazılmış: olağan davranış öğrenilemez.
        burst = [{**log, "timestamp": START + timedelta(seconds=index)}
                 for index, log in enumerate(parsed("ssh", lines))]
        model = LogAnomalyModel().train({"Az": few, "Kısa": burst, "Boş": [], "Yeterli": parsed("ssh", lines)})
        self.assertEqual(list(model.source_models), ["Yeterli"])
        self.assertEqual(training_progress([])["span_minutes"], 0)
        self.assertEqual(training_progress(few)["rows"], 400)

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
        # Kaynak adını kullanıcı belirler; "/" içeren ad kayıt biçimini bozmamalıdır.
        logs_by_source = {**self.apache, "a/b ../ç": parsed("ssh", ssh_lines()), "Az": []}
        path = Path(self.directory.name) / "saved.npz"
        trained = LogAnomalyModel(path).train(logs_by_source)
        loaded = LogAnomalyModel(path).load(logs_by_source)
        self.assertEqual(loaded.trained_rows, trained.trained_rows)
        self.assertEqual(list(loaded.source_models), ["Apache", "a/b ../ç"])
        for title in loaded.source_models:
            logs = logs_by_source[title]
            self.assertEqual(loaded.predict_batch(title, logs), trained.predict_batch(title, logs))
            self.assertEqual(loaded.predict_addresses(title, logs), trained.predict_addresses(title, logs))
        self.assertEqual(list(path.parent.glob("*.tmp")), [])

    def test_missing_outdated_or_damaged_model_is_rejected(self):
        directory = Path(self.directory.name)
        damaged = directory / "damaged.npz"
        damaged.write_bytes(b"PK bozuk")
        newer = {"Apache": self.apache["Apache"] + self.apache["Apache"][-1:]}
        for path, logs in (
            (None, self.apache), (directory / "yok.npz", self.apache), (damaged, self.apache), (self.path, newer),
        ):
            with self.subTest(path=path), self.assertRaises(ModelLoadError):
                LogAnomalyModel(path).load(logs)
        with mock.patch.object(LogAnomalyModel, "MODEL_VERSION", 999), self.assertRaises(ModelLoadError):
            LogAnomalyModel(self.path).load(self.apache)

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
                LogAnomalyModel(path).load(self.apache)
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
