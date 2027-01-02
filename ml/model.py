"""IsolationForest tabanlı anomali modelleri.

İki model birbirini tamamlar:
- Satır modeli nadir görülen log satırlarını bulur.
- Adres modeli olağandışı yoğun davranan IP'leri bulur. Saldırı satırları logda çok
  sık geçtiği için satır modeli onları normal sayar; bu yüzden ikinci model gerekir.
"""

import hashlib
import json
import math
import os
import re
from datetime import timedelta
from pathlib import Path

import numpy
from scipy.sparse import hstack
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics import confusion_matrix, precision_score, recall_score
from sklearn.model_selection import StratifiedKFold, cross_val_predict
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler

from detector import TIME_WINDOW, is_suspicious
from ip_utils import is_public_ip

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

# Geri bildirim ölçümü için her sınıfta gereken en az farklı mesaj ve en fazla kat sayısı.
MIN_FEEDBACK_PER_CLASS = 2
MAX_FEEDBACK_FOLDS = 5
# Mesajdaki terimlerin en az yarısı eğitimde görülmediyse model o mesaj için görüş bildirmez.
MIN_KNOWN_TERMS = 0.5
# Drift, her yarıda en az bu kadar kayıt varsa ölçülür; daha azı rastgele oynar.
MIN_DRIFT_ROWS = 50
# Tahminde aynı anda yoğun matrise çevrilen satır sayısı; büyük loglarda belleği sınırlar.
SCORE_CHUNK_ROWS = 1024


# Az veya kısa süreli veride sıradan satırlar "nadir" görünür. Bir kaynak bu iki eşiği
# de geçene kadar modeli kurulmaz ve hakkında hiçbir ML önerisi üretilmez.
MIN_TRAINING_ROWS = 500
MIN_TRAINING_SPAN = timedelta(hours=1)


def training_progress(logs):
    """Kaynağın eğitim eşiklerine göre durumu; kayıtlar zaman sırasında olmak zorunda değildir."""
    timestamps = [log["timestamp"] for log in logs]
    span = max(timestamps) - min(timestamps) if timestamps else timedelta(0)
    return {
        "ready": len(logs) >= MIN_TRAINING_ROWS and span >= MIN_TRAINING_SPAN,
        "rows": len(logs),
        "required_rows": MIN_TRAINING_ROWS,
        "span_minutes": int(span.total_seconds() // 60),
        "required_minutes": int(MIN_TRAINING_SPAN.total_seconds() // 60),
    }


class ModelLoadError(Exception):
    """Kayıtlı model yok, bozuk, bu sürümle uyumsuz veya güncel loglarla eğitilmemiş."""


def _average_path_length(counts):
    """IsolationForest makalesindeki c(n): n kayıtlı bir yaprağın beklenen ek derinliği."""
    counts = numpy.asarray(counts, dtype=float)
    larger = numpy.maximum(counts, 3.0)
    length = 2.0 * (numpy.log(larger - 1.0) + numpy.euler_gamma) - 2.0 * (larger - 1.0) / larger
    return numpy.where(counts <= 1, 0.0, numpy.where(counts == 2, 1.0, length))


class _Forest:
    """Eğitilmiş IsolationForest'in yalnızca sayı dizilerinden oluşan hâli.

    Diziler pickle olmadan saklanabilir; değiştirilmiş bir dosya kod çalıştıramaz.
    Skorlar sklearn'ün score_samples sonucuyla aynıdır.
    """

    ARRAYS = ("roots", "left", "right", "feature", "split", "path_length")

    def __init__(self, arrays, depth, normalizer):
        for name in self.ARRAYS:
            setattr(self, name, arrays[name])
        self.depth = int(depth)
        self.normalizer = float(normalizer)

    @classmethod
    def fit(cls, matrix):
        # IsolationForest veriyi rastgele böler; az bölmeyle yalnız kalan satırlar anormaldir.
        # Yani "nadir olanı" bulur, "tehlikeli olanı" değil. random_state sonucu tekrarlanabilir yapar.
        forest = IsolationForest(
            n_estimators=300,
            max_samples="auto",
            contamination="auto",
            random_state=42,
            n_jobs=-1,
        ).fit(matrix)
        trees = [estimator.tree_ for estimator in forest.estimators_]
        # Ağaçlar tek dizide uç uca eklenir; roots her ağacın başladığı yerdir.
        roots = numpy.cumsum([0] + [tree.node_count for tree in trees[:-1]])

        def children(name):
            # Yapraklar kendilerini gösterir; böylece her satır sabit sayıda adımda ilerler.
            return numpy.concatenate([
                numpy.where(getattr(tree, name) >= 0, getattr(tree, name), numpy.arange(tree.node_count)) + root
                for tree, root in zip(trees, roots)
            ])

        left, right = children("children_left"), children("children_right")
        node_depth = numpy.zeros(len(left))
        level, depth = roots, 0
        while len(level):
            node_depth[level] = depth
            inner = level[left[level] != level]
            level = numpy.concatenate([left[inner], right[inner]])
            depth += 1
        samples = numpy.concatenate([tree.n_node_samples for tree in trees])
        return cls({
            "roots": roots,
            "left": left,
            "right": right,
            "feature": numpy.maximum(numpy.concatenate([tree.feature for tree in trees]), 0),
            "split": numpy.concatenate([tree.threshold for tree in trees]),
            "path_length": node_depth + _average_path_length(samples),
        }, depth - 1, len(trees) * _average_path_length(forest.max_samples_))

    def score_samples(self, matrix):
        """-1 ile 0 arası skor; düşük değer daha anormaldir."""
        scores = []
        for start in range(0, matrix.shape[0], SCORE_CHUNK_ROWS):
            rows = matrix[start:start + SCORE_CHUNK_ROWS]
            rows = numpy.asarray(rows.toarray() if hasattr(rows, "toarray") else rows, dtype=numpy.float32)
            index = numpy.arange(len(rows))[:, None]
            nodes = numpy.tile(self.roots, (len(rows), 1))
            for _ in range(self.depth):
                goes_left = rows[index, self.feature[nodes]] <= self.split[nodes]
                nodes = numpy.where(goes_left, self.left[nodes], self.right[nodes])
            scores.append(-numpy.exp2(-self.path_length[nodes].sum(axis=1) / self.normalizer))
        return numpy.concatenate(scores)

    def state(self):
        return {
            **{f"forest_{name}": getattr(self, name) for name in self.ARRAYS},
            "forest_shape": numpy.array([self.depth, self.normalizer]),
        }

    @classmethod
    def from_state(cls, state):
        return cls({name: state[f"forest_{name}"] for name in cls.ARRAYS}, *state["forest_shape"])


# Model metin ya da kategori anlamaz, yalnızca sayılarla çalışır. Aşağıdaki üç
# fonksiyon bir log kaydını modele verilecek üç tür özelliğe hazırlar.
def _message_text(log):
    return _normalize_message(log.get("message"))


def _normalize_message(message):
    return " ".join(NUMBER_TOKEN_PATTERN.sub("num", str(message or "").lower()).split())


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
    """Tek bir log kaynağının özellik dönüştürücüleri, modeli ve eşiği."""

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
        scaler = StandardScaler().fit([_numeric_features(log) for log in logs])
        self.mean, self.scale = scaler.mean_, scaler.scale_

        # Eğitim: önce özellikler çıkarılır, sonra ormanın kararlarından eşik hesaplanır.
        matrix = self._features(logs, fit=True)
        self.forest = _Forest.fit(matrix)
        decisions = self.forest.score_samples(matrix)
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
            (numpy.array([_numeric_features(log) for log in logs]) - self.mean) / self.scale,
        ]).tocsr()

    def scores(self, logs):
        """0-1 arası anomali skoru: yüksek değer daha anormaldir, 0,5 tam eşiktir."""
        decisions = self.forest.score_samples(self._features(logs))
        # score_samples anormal satırlarda daha düşüktür, bu yüzden fark ters alınır.
        distances = (self.threshold - decisions) / self.spread
        # Sigmoid fonksiyonu herhangi bir sayıyı 0-1 aralığına sıkıştırır. min/max sınırı,
        # çok büyük değerlerde math.exp'in taşmasını önler.
        return [1.0 / (1.0 + math.exp(-min(max(distance, -50.0), 50.0))) for distance in distances]

    def state(self):
        """Modeli yeniden kurmaya yeten sayı ve metin dizileri."""
        return {
            "vocabulary": self.vectorizer.get_feature_names_out().astype(str),
            "idf": self.vectorizer.idf_,
            **{f"categories_{index}": values.astype(str) for index, values in enumerate(self.encoder.categories_)},
            "mean": self.mean,
            "scale": self.scale,
            "limits": numpy.array([self.threshold, self.spread]),
            **self.forest.state(),
        }

    @classmethod
    def from_state(cls, state):
        model = cls.__new__(cls)
        model.vectorizer = TfidfVectorizer(
            ngram_range=(1, 2), sublinear_tf=True, vocabulary=state["vocabulary"].tolist())
        model.vectorizer.idf_ = state["idf"]
        categories = [state[f"categories_{index}"].tolist() for index in range(3)]
        model.encoder = OneHotEncoder(categories=categories, handle_unknown="ignore")
        model.encoder.fit([[values[0] for values in categories]])
        model.mean, model.scale = state["mean"], state["scale"]
        model.threshold, model.spread = (float(value) for value in state["limits"])
        model.forest = _Forest.from_state(state)
        return model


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
    """Tek bir log kaynağındaki adreslerin davranışını karşılaştırır."""

    def __init__(self, groups):
        matrix = self._matrix(groups)
        scaler = StandardScaler().fit(matrix)
        self.mean, self.scale = scaler.mean_, scaler.scale_
        self.forest = _Forest.fit((matrix - self.mean) / self.scale)

    def state(self):
        return {"mean": self.mean, "scale": self.scale, **self.forest.state()}

    @classmethod
    def from_state(cls, state):
        model = cls.__new__(cls)
        model.mean, model.scale = state["mean"], state["scale"]
        model.forest = _Forest.from_state(state)
        return model

    @staticmethod
    def _matrix(groups):
        # log1p (logaritma), 5 ile 50 deneme arasındaki farkı 800 ile 850 arasındakinden
        # önemli kılar; tek bir çok yoğun adres diğerlerini gölgelemez.
        return numpy.log1p(numpy.array([_address_features(logs) for logs in groups.values()], dtype=float))

    def suspicious_addresses(self, groups):
        """Olağandışı adresleri {adres: skor} olarak döndürür; skor 0,5-1 arasındadır."""
        matrix = self._matrix(groups)
        scaled = (matrix - self.mean) / self.scale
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
    MODEL_VERSION = 8

    def __init__(self, model_path=None):
        # Yol verilmezse model yalnızca bellekte kalır.
        self.model_path = Path(model_path) if model_path else None
        self.fingerprint = None
        self.source_models = {}
        self.address_models = {}
        self.trained_rows = 0
        self.supervised_models = {}
        self.last_metrics = {}

    def train(self, logs_by_source, save=True):
        """Her kaynak için ayrı model eğitir; yeterli verisi olmayan kaynak atlanır."""
        self.fingerprint = self._fingerprint(logs_by_source)
        self.source_models, self.address_models = {}, {}
        self.trained_rows = 0
        for title, logs in logs_by_source.items():
            if not training_progress(logs)["ready"]:
                continue
            try:
                self.source_models[title] = _SourceModel(logs)
            except ValueError:  # Mesajlarda kullanılabilir kelime yok (ör. yalnızca noktalama).
                continue
            groups = _group_by_address(logs)
            if len(groups) >= MIN_ADDRESSES:
                self.address_models[title] = _AddressModel(groups)
            self.trained_rows += len(logs)
        if save and self.model_path:
            self.save()
        return self

    @classmethod
    def _fingerprint(cls, logs_by_source):
        """Eğitim verisinin özeti; yeni kayıt gelince kayıtlı model geçersiz sayılır."""
        digest = hashlib.sha256(str(cls.MODEL_VERSION).encode())
        for title, logs in sorted(logs_by_source.items()):
            digest.update(json.dumps([title, logs], default=str, sort_keys=True).encode())
        return digest.hexdigest()

    def save(self):
        """Modeli pickle içermeyen bir .npz dosyasına yazar."""
        arrays = {}
        # Kaynak adını kullanıcı belirler; dizi adlarında yerine sıra numarası kullanılır.
        titles = list(self.source_models)
        for kind, models in (("source", self.source_models), ("address", self.address_models)):
            for title, model in models.items():
                index = titles.index(title)
                arrays.update({f"{kind}/{index}/{name}": value for name, value in model.state().items()})
        meta = {
            "version": self.MODEL_VERSION, "fingerprint": self.fingerprint,
            "trained_rows": self.trained_rows, "titles": titles,
        }
        self.model_path.parent.mkdir(parents=True, exist_ok=True)
        # Önce geçici dosyaya yazılır; yarım kalan kayıt eski modeli bozmaz.
        temporary = self.model_path.with_name(f"{self.model_path.name}.{os.getpid()}.tmp")
        try:
            with temporary.open("wb") as handle:
                numpy.savez_compressed(handle, allow_pickle=False, meta=numpy.array(json.dumps(meta)), **arrays)
            os.replace(temporary, self.model_path)
        finally:
            temporary.unlink(missing_ok=True)

    def load(self, logs_by_source):
        """Kayıtlı modeli yükler; model bu loglarla eğitilmediyse ModelLoadError verir."""
        if not self.model_path or not self.model_path.is_file():
            raise ModelLoadError("Kayıtlı model yok")
        try:
            # allow_pickle=False: dosya değiştirilmiş olsa bile kod çalıştıramaz.
            with numpy.load(self.model_path, allow_pickle=False) as archive:
                meta = json.loads(str(archive["meta"]))
                if meta["version"] != self.MODEL_VERSION:
                    raise ModelLoadError("Kayıtlı model eski bir sürüme ait")
                if meta["fingerprint"] != self._fingerprint(logs_by_source):
                    raise ModelLoadError("Loglar model eğitildikten sonra değişmiş")
                states = {"source": {}, "address": {}}
                for key in archive.files:
                    if key != "meta":
                        kind, index, name = key.split("/")
                        states[kind].setdefault(meta["titles"][int(index)], {})[name] = archive[key]
            source_models = {key: _SourceModel.from_state(state) for key, state in states["source"].items()}
            address_models = {key: _AddressModel.from_state(state) for key, state in states["address"].items()}
            trained_rows = int(meta["trained_rows"])
        except ModelLoadError:
            raise
        except Exception as exc:  # Bozuk dosya pek çok farklı hata üretebilir; hepsinde yeniden eğitilir.
            raise ModelLoadError(f"Kayıtlı model okunamadı: {exc}") from exc
        self.source_models, self.address_models = source_models, address_models
        self.trained_rows, self.fingerprint = trained_rows, meta["fingerprint"]
        return self

    def predict_batch(self, title, logs):
        """Aynı kaynağın kayıtları için, kayıtlarla aynı sırada tahmin listesi döndürür."""
        if not logs:
            return []
        if title not in self.source_models:
            raise ValueError(f"'{title}' için eğitilmiş model yok")
        scores = self.source_models[title].scores(logs)
        return [self._prediction(log, score) for log, score in zip(logs, scores)]

    def predict_addresses(self, title, logs):
        """Olağandışı davranan adresleri {adres: skor} olarak döndürür."""
        groups = _group_by_address(logs)
        model = self.address_models.get(title)
        return model.suspicious_addresses(groups) if model and groups else {}

    def train_supervised(self, feedback):
        """Human-feedback kayıtlarından, log servisi başına denetimli model eğitir ve ölçer."""
        grouped = {}
        for item in feedback:
            if not isinstance(item, dict) or item.get("label") not in {"expected", "unexpected"}:
                continue
            text = _normalize_message(item.get("message"))
            if item.get("log_type") and text:
                # Aynı mesaj tek örnek sayılır ve son etiket geçerlidir. Kopyalar hem eğitim
                # hem test katına düşseydi ölçüm yine olduğundan iyi görünürdü.
                grouped.setdefault(str(item["log_type"]), {})[text] = int(item["label"] == "unexpected")
        self.supervised_models = {}
        self.last_metrics = {}
        for log_type, examples in grouped.items():
            texts, labels = list(examples), list(examples.values())
            smallest_class = min(labels.count(0), labels.count(1))
            if not smallest_class:
                continue
            pipeline = make_pipeline(
                TfidfVectorizer(max_features=400, ngram_range=(1, 2)),
                RandomForestClassifier(n_estimators=200, random_state=42, class_weight="balanced"),
            )
            try:
                metrics = self._cross_validate(pipeline, texts, labels, smallest_class)
                pipeline.fit(texts, labels)
            except ValueError:  # Mesajlarda kullanılabilir kelime yok (ör. yalnızca noktalama).
                continue
            self.supervised_models[log_type] = pipeline
            self.last_metrics[log_type] = metrics
        return self

    @staticmethod
    def _cross_validate(pipeline, texts, labels, smallest_class):
        """Her mesajı, onu görmeden eğitilmiş bir modelle tahmin edip başarıyı ölçer."""
        metrics = {
            "precision": None, "recall": None, "false_positive_rate": None,
            "samples": len(texts), "evaluation": "insufficient_data",
        }
        if smallest_class < MIN_FEEDBACK_PER_CLASS:
            return metrics
        folds = StratifiedKFold(min(MAX_FEEDBACK_FOLDS, smallest_class), shuffle=True, random_state=42)
        predictions = cross_val_predict(pipeline, texts, labels, cv=folds)
        tn, fp, _, _ = confusion_matrix(labels, predictions, labels=[0, 1]).ravel()
        return {
            **metrics,
            "precision": round(float(precision_score(labels, predictions, zero_division=0)), 4),
            "recall": round(float(recall_score(labels, predictions, zero_division=0)), 4),
            "false_positive_rate": round(float(fp / (fp + tn)), 4),
            "evaluation": f"{folds.get_n_splits()}-fold cross-validation",
        }

    def predict_supervised(self, log_type, messages):
        """Her mesaj için geri bildirim modelinin görüşünü, görüş yoksa None döndürür."""
        results = [None] * len(messages)
        pipeline = self.supervised_models.get(log_type)
        if pipeline is None:
            return results
        vectorizer = pipeline[0]
        analyze = vectorizer.build_analyzer()
        texts = {}
        for index, message in enumerate(messages):
            text = _normalize_message(message)
            terms = set(analyze(text))
            known = sum(term in vectorizer.vocabulary_ for term in terms)
            # Hiç benzeri işaretlenmemiş bir mesaj hakkında tahmin yürütülmez.
            if terms and known / len(terms) >= MIN_KNOWN_TERMS:
                texts.setdefault(text, []).append(index)
        if texts:
            probabilities = pipeline.predict_proba(list(texts))[:, 1]
            for indexes, probability in zip(texts.values(), probabilities):
                for index in indexes:
                    results[index] = {
                        "is_unexpected": bool(probability >= 0.5),
                        "probability": round(float(probability), 4),
                    }
        return results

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
        previous_text = [_message_text(log) for log in previous_logs]
        current_text = [_message_text(log) for log in current_logs]
        vectorizer = TfidfVectorizer(max_features=300)
        matrix = vectorizer.fit_transform(previous_text + current_text)
        previous_center = numpy.asarray(matrix[:len(previous_text)].mean(axis=0)).ravel()
        current_center = numpy.asarray(matrix[len(previous_text):].mean(axis=0)).ravel()
        distance = float(numpy.linalg.norm(previous_center - current_center))
        return {
            "drift": round(distance, 4),
            "status": "high" if distance >= 0.25 else "moderate" if distance >= 0.10 else "low",
        }

    @classmethod
    def drift_over_time(cls, logs_by_source):
        """Her kaynağın eski yarısını yeni yarısıyla karşılaştırır; genel sonuç en çok kayan kaynaktır.

        Kaynaklar birbiriyle karşılaştırılmaz: SSH ile Apache satırlarının farklı olması drift değildir.
        """
        sources = {}
        for title, logs in logs_by_source.items():
            ordered = sorted(logs, key=lambda log: log["timestamp"])
            midpoint = len(ordered) // 2
            if midpoint < MIN_DRIFT_ROWS:
                sources[title] = {"drift": 0.0, "status": "insufficient_data"}
                continue
            sources[title] = {
                **cls.drift_metrics(ordered[:midpoint], ordered[midpoint:]),
                "split_at": ordered[midpoint]["timestamp"].isoformat(sep=" ", timespec="seconds"),
            }
        measured = {title: item for title, item in sources.items() if item["status"] != "insufficient_data"}
        if not measured:
            return {"drift": 0.0, "status": "insufficient_data", "source": None, "sources": sources}
        worst = max(measured, key=lambda title: measured[title]["drift"])
        return {
            "drift": measured[worst]["drift"], "status": measured[worst]["status"],
            "source": worst, "sources": sources,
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
