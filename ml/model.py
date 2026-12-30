"""IsolationForest tabanlı anomali modelleri.

İki model birbirini tamamlar:
- Satır modeli nadir görülen log satırlarını bulur.
- Adres modeli olağandışı yoğun davranan IP'leri bulur. Saldırı satırları logda çok
  sık geçtiği için satır modeli onları normal sayar; bu yüzden ikinci model gerekir.
"""

import math
import re
from pathlib import Path

import numpy
from scipy.sparse import hstack
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics import confusion_matrix, precision_score, recall_score
from sklearn.preprocessing import OneHotEncoder, StandardScaler

from config import MODEL_DIR
from detector import TIME_WINDOW, is_suspicious
from ip_utils import is_public_ip
from parser import parse_line

# Rakam içeren kelimeler (PID, port, IP, blok numarası) modele tek bir işaret olarak
# verilir; yoksa sözlük, satırın türünü anlatmayan rastgele sayılarla dolar.
NUMBER_TOKEN_PATTERN = re.compile(r"\S*\d\S*")

# Tukey kuralı: ilk çeyreğin 1,5 IQR altında kalan kararlar aykırı sayılır. Sabit bir
# yüzdenin aksine, temiz bir logda hiç anomali çıkmamasına izin verir.
OUTLIER_IQR_FACTOR = 1.5
MIN_SPREAD = 1e-6

# Skor eşikleri: 0,50 ve üstü anomali, 0,60 ve üstü orta risk (ban önerilebilir),
# 0,75 ve üstü yüksek risk.
HIGH_RISK_SCORE = 0.75
MEDIUM_RISK_SCORE = 0.60
LONG_MESSAGE_LENGTH = 500

# Daha az adresle "olağan davranış" öğrenilemez; o kaynakta adres modeli kurulmaz.
MIN_ADDRESSES = 10


class ModelLoadError(Exception):
    """Kayıtlı model yok, bozuk veya bu sürümle uyumsuz."""


# Model metin ya da kategori anlamaz, yalnızca sayılarla çalışır. Aşağıdaki üç
# fonksiyon bir log kaydını modele verilecek üç tür özelliğe hazırlar.
def _message_text(log):
    message = NUMBER_TOKEN_PATTERN.sub("num", str(log.get("message") or "").lower())
    return " ".join(message.split())


def _categorical_features(log):
    return [str(log.get(name) or "unknown").lower() for name in ("event", "level", "component")]


def _numeric_features(log):
    message = str(log.get("message") or "")
    length = len(message)
    digits = sum(char.isdigit() for char in message)
    specials = sum(not char.isalnum() and not char.isspace() for char in message)
    repeat = max(1, int(log.get("repeat") or 1))
    hour = log["timestamp"].hour
    minute = log["timestamp"].minute
    # Sırasıyla: uzunluk, rakam oranı, özel karakter oranı, saat, dakika,
    # tekrar sayısı, IP var mı, alan adı var mı, şüpheli olay mı.
    return [
        length,
        digits / length if length else 0.0,
        specials / length if length else 0.0,
        hour,
        minute,
        math.log1p(repeat),
        1.0 if log.get("ip") else 0.0,
        1.0 if log.get("remote_host") else 0.0,
        1.0 if is_suspicious(log.get("event")) else 0.0,
    ]


class _SourceModel:
    """Tek bir log türünün özellik dönüştürücüleri, modeli ve eşiği."""

    def __init__(self, logs):
        # TF-IDF: mesajdaki kelimeleri, ne kadar ayırt edici olduklarına göre sayıya çevirir.
        self.vectorizer = TfidfVectorizer(
            max_features=600,
            ngram_range=(1, 2),
            min_df=1,
            sublinear_tf=True,
        )
        # One-hot: "event", "level" gibi kategorileri 0/1 sütunlarına çevirir.
        self.encoder = OneHotEncoder(handle_unknown="ignore")
        # Sayısal özellikleri aynı ölçeğe getirir; yoksa uzunluk, oranları ezerdi.
        self.scaler = StandardScaler()
        # IsolationForest veriyi rastgele böler; az bölmeyle yalnız kalan satırlar anormaldir.
        # Yani "nadir olanı" bulur, "tehlikeli olanı" değil. random_state sonucu tekrarlanabilir yapar.
        self.forest = IsolationForest(
            n_estimators=300,
            max_samples="auto",
            contamination="auto",
            random_state=42,
            n_jobs=-1,
        )

        # Eğitim: önce özellikler çıkarılır, sonra ormanın kararlarından eşik hesaplanır.
        matrix = self._features(logs, fit=True)
        decisions = self.forest.fit(matrix).decision_function(matrix)
        first_quartile, third_quartile = numpy.quantile(decisions, [0.25, 0.75])
        self.spread = max(float(third_quartile - first_quartile), MIN_SPREAD)
        self.threshold = float(first_quartile) - OUTLIER_IQR_FACTOR * self.spread

    def _features(self, logs, fit=False):
        # Eğitimde dönüştürücüler veriyi öğrenir (fit_transform); tahminde öğrenilen
        # dönüşüm aynen uygulanır (transform). hstack sütunları yan yana birleştirir.
        method = "fit_transform" if fit else "transform"
        return hstack([
            getattr(self.vectorizer, method)([_message_text(log) for log in logs]),
            getattr(self.encoder, method)([_categorical_features(log) for log in logs]),
            getattr(self.scaler, method)([_numeric_features(log) for log in logs]),
        ]).tocsr()

    def scores(self, logs):
        """0-1 arası anomali skoru: yüksek değer daha anormaldir, 0,5 tam eşiktir."""
        decisions = self.forest.decision_function(self._features(logs))
        # decision_function anormal satırlarda daha düşüktür, bu yüzden fark ters alınır.
        distances = (self.threshold - decisions) / self.spread
        # Sigmoid fonksiyonu herhangi bir sayıyı 0-1 aralığına sıkıştırır. min/max sınırı,
        # çok büyük değerlerde math.exp'in taşmasını önler.
        return [1.0 / (1.0 + math.exp(-min(max(distance, -50.0), 50.0))) for distance in distances]


# Kayıtları uzak adrese (IP ya da alan adı) göre gruplar; adresi olmayanlar atlanır.
def _group_by_address(logs):
    groups = {}
    for log in logs:
        address = log.get("ip") or log.get("remote_host")
        if address:
            groups.setdefault(address, []).append(log)
    return groups


# Kayan pencere: 60 saniye içine sığan en fazla olay sayısını bulur.
def _peak_count(logs):
    ordered = sorted(logs, key=lambda log: log["timestamp"])
    peak = count = start = 0
    for log in ordered:
        count += log["repeat"]
        # Pencerenin dışında kalan eski olaylar baştan çıkarılır.
        while log["timestamp"] - ordered[start]["timestamp"] > TIME_WINDOW:
            count -= ordered[start]["repeat"]
            start += 1
        peak = max(peak, count)
    return peak


# Bir adresin tüm kayıtlarını tek satırlık davranış özetine çevirir. Sırasıyla: toplam olay,
# şüpheli olay, 60 sn'deki en fazla şüpheli olay, 60 sn'deki en fazla olay, denenen kullanıcı sayısı.
def _address_features(logs):
    suspicious = [log for log in logs if is_suspicious(log.get("event"))]
    total = sum(max(1, int(log.get("repeat") or 1)) for log in logs)
    suspicious_total = sum(max(1, int(log.get("repeat") or 1)) for log in suspicious)
    unique_events = len({log.get("event") for log in logs if log.get("event")})
    return [
        total,
        suspicious_total,
        suspicious_total / total if total else 0.0,
        _peak_count(suspicious),
        _peak_count(logs),
        unique_events,
        len({log.get("username") for log in suspicious if log.get("username")}),
        len({log.get("component") for log in logs if log.get("component")}),
    ]


class _AddressModel:
    """Tek bir log türündeki adreslerin davranışını karşılaştırır."""

    def __init__(self, groups):
        self.scaler = StandardScaler()
        self.forest = IsolationForest(
            n_estimators=300,
            max_samples="auto",
            contamination="auto",
            random_state=42,
            n_jobs=-1,
        )
        self.forest.fit(self.scaler.fit_transform(self._matrix(groups)))

    @staticmethod
    def _matrix(groups):
        # log1p (logaritma), 5 ile 50 deneme arasındaki farkı 800 ile 850 arasındakinden
        # önemli kılar; tek bir çok yoğun adres diğerlerini gölgelemez.
        return numpy.log1p(numpy.array([_address_features(logs) for logs in groups.values()], dtype=float))

    def suspicious_addresses(self, groups):
        """Olağandışı adresleri {adres: skor} olarak döndürür; skor 0,5-1 arasındadır."""
        matrix = self._matrix(groups)
        scaled = self.scaler.transform(matrix)
        # score_samples -1 ile 0 arasındadır; işareti çevrilince yüksek skor daha anormaldir.
        scores = -self.forest.score_samples(scaled)
        # Tek satırlık sakin bir adres de "farklı" görünebilir. Adresin ayrıca
        # ortalamadan yoğun olması, şüpheli olay içermesi ve şüpheli olay oranının
        # en az yarısı olması aranır.
        flagged = (
            (scores > 0.5)
            & (scaled.mean(axis=1) > 0)
            & (matrix[:, 1] > 0)
            & (matrix[:, 2] >= 0.5)
        )
        return {
            address: round(float(score), 4)
            for address, score, is_flagged in zip(groups, scores, flagged)
            if is_flagged
        }


class LogAnomalyModel:
    # Özellikler veya kayıt biçimi değiştiğinde eğitim şemasını yeniden tanımlar.
    MODEL_VERSION = 6

    def __init__(self, model_path=None):
        self.model_path = Path(model_path or MODEL_DIR / "log_anomaly.joblib")
        self.source_models = {}
        self.address_models = {}
        self.trained_rows = 0
        self.supervised_models = {}
        self.last_metrics = {}

    def train(self, log_files, save=True):
        """Her log türü için ayrı model eğitir: kaynakların biçimleri karşılaştırılamaz."""
        logs_by_type = {}
        for log_type, path in log_files.values():
            path = Path(path)
            if not path.is_file():
                continue
            with path.open("r", encoding="utf-8", errors="replace") as handle:
                parsed_logs = [log for log in (parse_line(log_type, line) for line in handle) if log]
            if parsed_logs:
                # Aynı türden birden fazla dosya varsa kayıtları birleştirilir.
                logs_by_type.setdefault(log_type, []).extend(parsed_logs)
        if not logs_by_type:
            raise ValueError("Eğitim için kullanılabilir kayıt bulunamadı")

        self.source_models = {log_type: _SourceModel(logs) for log_type, logs in logs_by_type.items()}
        self.address_models = {}
        for log_type, logs in logs_by_type.items():
            groups = _group_by_address(logs)
            if len(groups) >= MIN_ADDRESSES:
                self.address_models[log_type] = _AddressModel(groups)
        self.trained_rows = sum(len(logs) for logs in logs_by_type.values())
        # Modeller kalıcı pickle/joblib dosyasından yüklenmez. Dosya tabanlı model
        # yükleme, değiştirilmiş bir dosyanın keyfi Python kodu çalıştırmasına yol açar.
        # save parametresi geriye dönük API uyumluluğu için korunur; artık kullanılmaz.
        return self

    def predict_batch(self, log_type, logs):
        """Aynı türden kayıtlar için, kayıtlarla aynı sırada tahmin listesi döndürür."""
        if not logs:
            return []
        if log_type not in self.source_models:
            raise ValueError(f"'{log_type}' için eğitilmiş model yok")
        # Kaydın türüne ait model kullanılır; zip ile her kayıt kendi skoruyla eşlenir.
        scores = self.source_models[log_type].scores(logs)
        return [self._prediction(log, score) for log, score in zip(logs, scores)]

    def predict_addresses(self, log_type, logs):
        """Olağandışı davranan adresleri {adres: skor} olarak döndürür."""
        groups = _group_by_address(logs)
        model = self.address_models.get(log_type)
        return model.suspicious_addresses(groups) if model and groups else {}

    def train_supervised(self, feedback):
        """Human-feedback kayıtlarından denetimli model eğitir."""
        grouped = {}
        for item in feedback:
            if item.get("label") not in {"expected", "unexpected"}:
                continue
            log_type = item.get("log_type")
            if log_type:
                grouped.setdefault(log_type, []).append(item)
        self.supervised_models = {}
        self.last_metrics = {}
        for log_type, items in grouped.items():
            if len(items) < 2 or len({item["label"] for item in items}) < 2:
                continue
            vectorizer = TfidfVectorizer(max_features=400, ngram_range=(1, 2))
            matrix = vectorizer.fit_transform([
                NUMBER_TOKEN_PATTERN.sub("num", str(item.get("message") or "").lower())
                for item in items
            ])
            labels = [1 if item["label"] == "unexpected" else 0 for item in items]
            model = RandomForestClassifier(n_estimators=200, random_state=42, class_weight="balanced")
            model.fit(matrix, labels)
            predictions = model.predict(matrix)
            precision = precision_score(labels, predictions, zero_division=0)
            recall = recall_score(labels, predictions, zero_division=0)
            tn, fp, fn, tp = confusion_matrix(labels, predictions, labels=[0, 1]).ravel()
            self.supervised_models[log_type] = (vectorizer, model)
            self.last_metrics[log_type] = {
                "precision": round(float(precision), 4),
                "recall": round(float(recall), 4),
                "false_positive_rate": round(float(fp / (fp + tn)) if fp + tn else 0.0, 4),
                "samples": len(items),
            }
        return self

    def predict_supervised(self, log_type, message):
        model_pair = self.supervised_models.get(log_type)
        if not model_pair:
            return None
        vectorizer, model = model_pair
        matrix = vectorizer.transform([NUMBER_TOKEN_PATTERN.sub("num", str(message or "").lower())])
        return {
            "is_unexpected": bool(model.predict(matrix)[0]),
            "probability": round(float(model.predict_proba(matrix)[0][1]), 4),
        }

    @staticmethod
    def quality_metrics(logs):
        """Boş/bozuk kayıt oranı ve zaman kayması gibi veri kalitesi ölçülerini döndürür."""
        total = len(logs)
        if not total:
            return {"total": 0, "missing_message": 0.0, "missing_timestamp": 0.0, "duplicate_ratio": 0.0}
        messages = [str(log.get("message") or "") for log in logs]
        timestamps = [log.get("timestamp") for log in logs]
        unique = len(set(messages))
        return {
            "total": total,
            "missing_message": round(sum(not value for value in messages) / total, 4),
            "missing_timestamp": round(sum(value is None for value in timestamps) / total, 4),
            "duplicate_ratio": round(1.0 - (unique / total), 4),
        }

    @staticmethod
    def drift_metrics(previous_logs, current_logs):
        """Basit TF-IDF merkez kayması: 0'a yakın değer benzer dağılım demektir."""
        if not previous_logs or not current_logs:
            return {"drift": 0.0, "status": "insufficient_data"}
        previous_text = [" ".join(NUMBER_TOKEN_PATTERN.sub("num", str(log.get("message") or "").lower()).split()) for log in previous_logs]
        current_text = [" ".join(NUMBER_TOKEN_PATTERN.sub("num", str(log.get("message") or "").lower()).split()) for log in current_logs]
        vectorizer = TfidfVectorizer(max_features=300)
        matrix = vectorizer.fit_transform(previous_text + current_text)
        previous_center = numpy.asarray(matrix[:len(previous_text)].mean(axis=0)).ravel()
        current_center = numpy.asarray(matrix[len(previous_text):].mean(axis=0)).ravel()
        distance = float(numpy.linalg.norm(previous_center - current_center))
        return {
            "drift": round(distance, 4),
            "status": "high" if distance >= 0.25 else "moderate" if distance >= 0.10 else "low",
        }

    @staticmethod
    def _prediction(log, score):
        is_anomaly = score >= 0.5
        reasons = []
        if is_anomaly:
            reasons.append("IsolationForest anomali skoru")
            if (log.get("repeat") or 1) > 1:
                reasons.append("tekrarlanan olay")
            if is_suspicious(log.get("event")):
                reasons.append("şüpheli olay türü")
            if not log.get("event"):
                reasons.append("bilinmeyen olay")
            if len(log.get("message") or "") > LONG_MESSAGE_LENGTH:
                reasons.append("uzun mesaj")
        return {
            "is_anomaly": is_anomaly,
            "score": round(score, 4),
            "reason": ", ".join(reasons) or "normal davranış",
            "risk_level": (
                "high" if score >= HIGH_RISK_SCORE else
                "medium" if score >= MEDIUM_RISK_SCORE else
                "low"
            ),
            # İç ağ adresleri (ör. HDFS düğümleri) için ban önerilmez.
            "ban_recommended": score >= MEDIUM_RISK_SCORE and is_public_ip(log.get("ip")),
        }

    def load(self):
        raise ModelLoadError("Kalıcı model yükleme güvenlik nedeniyle devre dışı")
