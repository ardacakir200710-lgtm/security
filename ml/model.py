from pathlib import Path

import numpy
from joblib import dump, load
from scipy.sparse import hstack
from sklearn.ensemble import IsolationForest
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.preprocessing import OneHotEncoder, StandardScaler

from config import MODEL_DIR
from parser import parser


class LogAnomalyModel:
    MODEL_VERSION = 2

    def __init__(self, model_path=None):
        self.model_path = Path(model_path or MODEL_DIR / "log_anomaly.joblib")
        self.vectorizer = None
        self.encoder = None
        self.scaler = None
        self.model = None
        self.anomaly_threshold = 0.0
        self.trained_rows = 0

    @staticmethod
    def extract_features(log):
        message = str(log.get("message", "") or "")
        timestamp = log.get("timestamp")
        digit_count = sum(ch.isdigit() for ch in message)
        special_count = sum(not ch.isalnum() and not ch.isspace() for ch in message)
        length = len(message)
        component = str(log.get("component", "") or "unknown").lower()
        timestamp_hour = float(timestamp.hour if timestamp is not None else 0)
        weekday = float(timestamp.weekday() if timestamp is not None else 0)
        return {
            "message": message,
            "event": str(log.get("event", "") or "unknown").lower(),
            "level": str(log.get("level", "") or "unknown").upper(),
            "service": str(log.get("service", "") or "unknown").lower(),
            "component": component,
            "message_length": float(length),
            "digit_ratio": digit_count / length if length else 0.0,
            "special_ratio": special_count / length if length else 0.0,
            "hour": timestamp_hour,
            "weekday": weekday,
            "has_ip": 1.0 if log.get("ip") else 0.0,
        }

    def train(self, log_files, save=True):
        records = []
        for key, value in log_files.items():
            log_type, path = value if isinstance(value, tuple) else (key, value)
            path = Path(path)
            if not path.is_file():
                continue
            with path.open("r", encoding="utf-8", errors="replace") as handle:
                for line in handle:
                    parsed = parser(log_type, line)
                    if parsed:
                        records.append(self.extract_features(parsed))
        if not records:
            raise ValueError("Egitim icin kullanilabilir kayit bulunamadi")

        self.vectorizer = TfidfVectorizer(max_features=1000, ngram_range=(1, 2))
        self.encoder = OneHotEncoder(handle_unknown="ignore")
        self.scaler = StandardScaler()
        self.model = IsolationForest(
            n_estimators=250,
            contamination="auto",
            max_samples="auto",
            random_state=42,
            n_jobs=-1,
        )
        matrix = self._transform(records)
        self.model.fit(matrix)
        self.anomaly_threshold = float(numpy.quantile(self.model.decision_function(matrix), 0.05))
        self.trained_rows = len(records)
        if save:
            self.model_path.parent.mkdir(parents=True, exist_ok=True)
            dump(self._bundle(), self.model_path)
        return self

    def _transform(self, records):
        messages = [record["message"] for record in records]
        categorical = [
            [
                record["event"],
                record["level"],
                record["service"],
                record["component"],
            ]
            for record in records
        ]
        numeric = numpy.array([
            [
                record["message_length"],
                record["digit_ratio"],
                record["special_ratio"],
                record["hour"],
                record["weekday"],
                record["has_ip"],
            ]
            for record in records
        ], dtype=float)
        return hstack([
            self.vectorizer.fit_transform(messages),
            self.encoder.fit_transform(categorical),
            self.scaler.fit_transform(numeric),
        ])

    def predict_batch(self, logs):
        if self.model is None:
            raise RuntimeError("Model egitilmedi")
        if not logs:
            return []
        features = [self.extract_features(log) for log in logs]
        matrix = hstack([
            self.vectorizer.transform([item["message"] for item in features]),
            self.encoder.transform([
                [item["event"], item["level"], item["service"], item["component"]]
                for item in features
            ]),
            self.scaler.transform([
                [
                    item["message_length"],
                    item["digit_ratio"],
                    item["special_ratio"],
                    item["hour"],
                    item["weekday"],
                    item["has_ip"],
                ]
                for item in features
            ]),
        ])
        decisions = self.model.decision_function(matrix)
        predictions = []
        for item, decision_value in zip(features, decisions):
            decision = float(decision_value)
            score = 1.0 / (1.0 + pow(2.718281828459045, self.anomaly_threshold - decision))
            anomaly = decision <= self.anomaly_threshold
            reasons = []
            if item["event"] in {"unknown", ""}:
                reasons.append("bilinmeyen event")
            if item["message_length"] > 500:
                reasons.append("uzun mesaj")
            if anomaly:
                reasons.append("IsolationForest anomali skoru")
            risk_level = "high" if score >= 0.75 else "medium" if score >= 0.60 else "low"
            predictions.append({
                "is_anomaly": bool(anomaly),
                "score": round(score, 4),
                "reason": ", ".join(reasons) if reasons else "normal davranış",
                "risk_level": risk_level,
                "ban_recommended": bool(anomaly and item["has_ip"] and score >= 0.60),
                "confidence": risk_level,
            })
        return predictions

    def load(self):
        bundle = load(self.model_path)
        if bundle.get("model_version") != self.MODEL_VERSION:
            raise ValueError("Model sürümü uyumsuz")
        self.vectorizer = bundle["vectorizer"]
        self.encoder = bundle["encoder"]
        self.scaler = bundle["scaler"]
        self.model = bundle["model"]
        self.anomaly_threshold = bundle["anomaly_threshold"]
        self.trained_rows = bundle["trained_rows"]
        return self

    def _bundle(self):
        return {
            "vectorizer": self.vectorizer,
            "encoder": self.encoder,
            "scaler": self.scaler,
            "model": self.model,
            "anomaly_threshold": self.anomaly_threshold,
            "trained_rows": self.trained_rows,
            "model_version": self.MODEL_VERSION,
        }
