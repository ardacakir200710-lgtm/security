"""IsolationForest tabanlı anomali modelleri.

İki model birbirini tamamlar:
- Satır modeli nadir görülen log satırlarını bulur.
- Adres modeli olağandışı yoğun davranan IP'leri bulur. Saldırı satırları logda çok
  sık geçtiği için satır modeli onları normal sayar; bu yüzden ikinci model gerekir.
"""

import math
import os
import re
from pathlib import Path

import numpy
from joblib import dump, load
from scipy.sparse import hstack
from sklearn.ensemble import IsolationForest
from sklearn.feature_extraction.text import TfidfVectorizer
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
    return NUMBER_TOKEN_PATTERN.sub("num", str(log.get("message") or "").lower())


def _categorical_features(log):
    return [str(log.get(name) or "unknown").lower() for name in ("event", "level", "component")]


def _numeric_features(log):
    message = str(log.get("message") or "")
    length = len(message)
    digits = sum(char.isdigit() for char in message)
    specials = sum(not char.isalnum() and not char.isspace() for char in message)
    # Sırasıyla: mesaj uzunluğu, rakam oranı, özel karakter oranı, saat, IP var mı.
    return [
        length,
        digits / length if length else 0.0,
        specials / length if length else 0.0,
        log["timestamp"].hour,
        1.0 if log.get("ip") else 0.0,
    ]


class _SourceModel:
    """Tek bir log türünün özellik dönüştürücüleri, modeli ve eşiği."""

    def __init__(self, logs):
        # TF-IDF: mesajdaki kelimeleri, ne kadar ayırt edici olduklarına göre sayıya çevirir.
        self.vectorizer = TfidfVectorizer(max_features=300)
        # One-hot: "event", "level" gibi kategorileri 0/1 sütunlarına çevirir.
        self.encoder = OneHotEncoder(handle_unknown="ignore")
        # Sayısal özellikleri aynı ölçeğe getirir; yoksa uzunluk, oranları ezerdi.
        self.scaler = StandardScaler()
        # IsolationForest veriyi rastgele böler; az bölmeyle yalnız kalan satırlar anormaldir.
        # Yani "nadir olanı" bulur, "tehlikeli olanı" değil. random_state sonucu tekrarlanabilir yapar.
        self.forest = IsolationForest(n_estimators=200, random_state=42)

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
    suspicious = [log for log in logs if is_suspicious(log["event"])]
    return [
        sum(log["repeat"] for log in logs),
        sum(log["repeat"] for log in suspicious),
        _peak_count(suspicious),
        _peak_count(logs),
        len({log["username"] for log in suspicious if log["username"]}),
    ]


class _AddressModel:
    """Tek bir log türündeki adreslerin davranışını karşılaştırır."""

    def __init__(self, groups):
        self.scaler = StandardScaler()
        self.forest = IsolationForest(n_estimators=200, random_state=42)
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
        # Tek satırlık sakin bir adres de "farklı" görünebilir. Bu yüzden adresin ayrıca
        # ortalamadan yoğun olması (scaled > 0) ve şüpheli olay içermesi aranır.
        flagged = (scores > 0.5) & (scaled.mean(axis=1) > 0) & (matrix[:, 1] > 0)
        return {
            address: round(float(score), 4)
            for address, score, is_flagged in zip(groups, scores, flagged)
            if is_flagged
        }


class LogAnomalyModel:
    # Özellikler ya da kayıt biçimi değişince artırılır; eski dosyalar böylece reddedilir.
    MODEL_VERSION = 4

    def __init__(self, model_path=None):
        self.model_path = Path(model_path or MODEL_DIR / "log_anomaly.joblib")
        self.source_models = {}
        self.address_models = {}
        self.trained_rows = 0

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
        if save:
            self._save()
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

    @staticmethod
    def _prediction(log, score):
        is_anomaly = score >= 0.5
        reasons = []
        if is_anomaly:
            reasons.append("IsolationForest anomali skoru")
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
        try:
            # joblib dosyayı açarken içindeki kodu çalıştırabilir; yalnızca kendi ürettiğimiz
            # dosya yüklenmelidir.
            bundle = load(self.model_path)
            if bundle["model_version"] != self.MODEL_VERSION:
                raise ModelLoadError("Model sürümü uyumsuz")
            self.source_models = bundle["source_models"]
            self.address_models = bundle["address_models"]
            self.trained_rows = bundle["trained_rows"]
        except ModelLoadError:
            raise
        except Exception as exc:  # Bozuk bir pickle neredeyse her türde hata verebilir.
            raise ModelLoadError(f"Model yüklenemedi: {exc}") from exc
        return self

    def _save(self):
        """Yarım dosya kalmaması için önce geçici dosyaya yazar."""
        self.model_path.parent.mkdir(parents=True, exist_ok=True)
        temporary_path = self.model_path.with_suffix(".tmp")
        dump({
            "model_version": self.MODEL_VERSION,
            "source_models": self.source_models,
            "address_models": self.address_models,
            "trained_rows": self.trained_rows,
        }, temporary_path)
        os.replace(temporary_path, self.model_path)
