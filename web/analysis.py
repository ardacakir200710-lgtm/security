"""Canlı log kaynaklarında ML analizi yapar, sonuçları saklar ve ilerlemeyi yayınlar."""

import logging
from threading import Lock

from detector import is_suspicious
from ip_utils import is_public_ip

from .live_logs import load_live_logs

logger = logging.getLogger(__name__)

# Listelerin üst sınırları yanıtın gereksiz büyümesini önler.
MAX_ANOMALIES = 50
# Brute-force alarmı yoksa bir adresin raporlanması için gereken toplam başarısız giriş.
MIN_FAILED_LOGINS = 3
MAX_BAN_RECOMMENDATIONS = 200
# Geri bildirim modeli bir satırın ban önerisini ancak bu kadar emin olunca kaldırır.
FEEDBACK_CONFIDENCE = 0.7
SEVERITY_BY_LEVEL = {"CRITICAL": "critical", "FATAL": "critical", "ERROR": "high", "WARNING": "medium"}
SOURCE_RELIABILITY = {"OpenSSH": 0.90, "Apache": 0.85, "Linux": 0.90, "HDFS": 0.80, "Windows": 0.95, "Android": 0.75, "BGL": 0.85}
SEVERITY_SCORE = {"critical": 40, "high": 30, "medium": 20, "low": 10}


def _severity_from_risk_score(risk_score):
    if risk_score >= 80:
        return "critical"
    if risk_score >= 60:
        return "high"
    if risk_score >= 30:
        return "medium"
    return "low"


def is_reportable(event_type, count, event_types, has_alarm):
    """Yanlış yazılmış bir parola gibi tekil başarısız girişleri rapor dışında tutar."""
    # sshd her "Failed password" için ayrıca bir PAM satırı yazar; ikisi tek denemedir.
    if event_type == "pam_authentication_failures" and "failed_login" in event_types:
        return False
    if event_type in {"failed_login", "pam_authentication_failures"}:
        return has_alarm or count >= MIN_FAILED_LOGINS or "invalid_user" in event_types
    return True


def score_finding(base_severity, count, source_title, distinct_events):
    """Bir bulgunun risk puanını ve bu puana karşılık gelen önem düzeyini döndürür."""
    repeat_score = min(25, count * 2)
    source_score = round(SOURCE_RELIABILITY.get(source_title, 0.70) * 20)
    ip_history_score = min(15, distinct_events * 5)
    risk_score = min(100, SEVERITY_SCORE.get(base_severity, 10) + repeat_score + source_score + ip_history_score)
    return risk_score, _severity_from_risk_score(risk_score)


def _format_timestamp(timestamp):
    return timestamp.isoformat(sep=" ", timespec="seconds")


def _build_anomalies(logs, predictions):
    """Anomalileri en yüksek skordan başlayarak sıralar."""
    anomalies = [
        {
            "service": log["service"],
            "event": log["event"],
            "ip": log["ip"],
            "timestamp": _format_timestamp(log["timestamp"]),
            "message": log["message"],
            "score": prediction["score"],
            "reason": prediction["reason"],
            "risk_level": prediction["risk_level"],
            # Nadir ama zararsız satırlar (ör. bağlantı kapanışı) ban nedeni değildir.
            "ban_recommended": prediction["ban_recommended"] and is_suspicious(log["event"]),
        }
        for log, prediction in zip(logs, predictions)
        if prediction["is_anomaly"]
    ]
    return sorted(anomalies, key=lambda item: item["score"], reverse=True)


def _add_feedback_opinions(model, items):
    """Kayıtlara, kullanıcı geri bildirimiyle eğitilmiş modelin görüşünü "feedback" alanıyla ekler."""
    by_service = {}
    for item in items:
        by_service.setdefault(item["service"], []).append(item)
    for service, group in by_service.items():
        opinions = model.predict_supervised(service, [item["message"] for item in group])
        for item, opinion in zip(group, opinions):
            if opinion:
                item["feedback"] = opinion


def _apply_feedback_to_anomalies(anomalies):
    """"Beklenen" denen satırlara benzeyen nadir satırlar tek başına ban nedeni olmaz."""
    for item in anomalies:
        opinion = item.get("feedback")
        if opinion and opinion["probability"] <= 1 - FEEDBACK_CONFIDENCE:
            item["ban_recommended"] = False
            item["reason"] += ", geri bildirime göre beklenen"
        elif opinion and opinion["probability"] >= FEEDBACK_CONFIDENCE:
            item["reason"] += ", geri bildirime göre beklenmeyen"


def _build_ban_recommendations(anomalies, suspicious_addresses):
    """ML'in ban önerileri; kesin kural bulguları canlı bulgularla birlikte ayrıca gelir."""
    by_ip = {}

    def add(ip, reason, score):
        # Alan adları banlanamaz; iç ağ adreslerini banlamak ise kendi sistemlerimizi keser.
        if not is_public_ip(ip):
            return
        item = by_ip.setdefault(ip, {"ip": ip, "confirmed": False, "score": 0.0, "reasons": []})
        item["score"] = max(item["score"], score)
        item["reasons"].append(reason)

    # 1) Adres modeli: olağandışı yoğun IP'ler
    for address, score in suspicious_addresses.items():
        add(address, f"ML: olağandışı IP davranışı (%{score * 100:.0f})", score)
    # 2) Satır modeli: IP başına yalnızca en yüksek skorlu satır (liste skora göre sıralıdır)
    seen = set()
    for item in anomalies:
        if item["ban_recommended"] and item["ip"] not in seen:
            seen.add(item["ip"])
            add(item["ip"], f"ML: nadir log satırı (%{item['score'] * 100:.0f})", item["score"])

    return sorted(by_ip.values(), key=lambda item: item["score"], reverse=True)


class AnalysisRunner:
    def __init__(self, db_path, broker, model_path=None, feedback=list, titles=lambda: None, findings=list):
        # broker olayları tarayıcılara iletir. feedback geri bildirim kayıtlarını, titles
        # izlenen kaynak adlarını (None: hepsi), findings canlı bulguları döndüren fonksiyondur.
        self._db_path = db_path
        self._broker = broker
        self._model_path = model_path
        self._feedback = feedback
        self._titles = titles
        self._findings = findings
        # Kilit, aynı anda yalnızca bir analiz çalışmasını sağlar.
        self._lock = Lock()
        self._reset()

    def _reset(self):
        # Sonuçlar yerinde değiştirilmez, her seferinde yeni sözlük atanır; böylece
        # /api/status başka iş parçacığında yarım güncellenmiş veri okumaz.
        self._results = {}
        self._errors = {}
        self._opinions = []
        self._fatal_error = None

    def status(self):
        return {
            "running": self._lock.locked(),
            "sources": self._results,
            "errors": self._errors,
            "finding_opinions": self._opinions,
            "analysis_error": self._fatal_error,
        }

    def try_start(self):
        """Analiz hakkını alır; True dönerse ardından run() mutlaka çağrılmalıdır."""
        # blocking=False: kilit doluysa beklemeden False döner.
        return self._lock.acquire(blocking=False)

    def run(self, retrain=False):
        try:
            self._reset()
            self._execute(retrain)
        # Hata burada yakalanmazsa arka plan görevinde kaybolur ve panel sonsuza dek beklerdi.
        except Exception as exc:
            logger.exception("Analiz tamamlanamadı")
            self._fatal_error = str(exc) or type(exc).__name__
        finally:
            self._lock.release()
        # Kilit bırakıldıktan sonra yayınlanır ki istemci hemen yeniden başlatabilsin.
        if self._fatal_error:
            self._broker.publish("analysis_error", error=self._fatal_error)
        else:
            self._broker.publish("analysis_complete")

    def _execute(self, retrain):
        logs_by_source = load_live_logs(self._db_path, self._titles())
        self._broker.publish("analysis_start", total=len(logs_by_source))
        model = self._get_model(logs_by_source, retrain).train_supervised(self._feedback())
        for title, logs in logs_by_source.items():
            self._run_source(title, logs, model)
        # Kural bulguları gizlenmez ve puanları değişmez; model görüşü yalnızca yanında gösterilir.
        findings = [{"service": item["service"], "message": item["message"]} for item in self._findings()]
        _add_feedback_opinions(model, findings)
        self._opinions = [item for item in findings if "feedback" in item]
        self._broker.publish("finding_opinions", items=self._opinions)

    def _get_model(self, logs_by_source, retrain):
        # Ağır ML kütüphaneleri yalnızca analiz yapan süreçte yüklenir (bkz. web/worker.py).
        from ml import LogAnomalyModel, ModelLoadError

        # Kayıtlı model yalnızca aynı kayıtlarla eğitildiyse kullanılır; yeni log gelince yenilenir.
        model = LogAnomalyModel(self._model_path)
        try:
            if retrain:
                raise ModelLoadError("Yeniden eğitim istendi")
            return model.load(logs_by_source)
        except ModelLoadError as exc:
            logger.info("Model eğitiliyor: %s", exc)
        model.train(logs_by_source, save=False)
        if self._model_path and model.source_models:
            try:
                model.save()
            except OSError:  # Disk dolu ya da dosya kilitli: analiz bellekteki modelle sürer.
                logger.warning("Model kaydedilemedi", exc_info=True)
        return model

    def _run_source(self, title, logs, model):
        """Bir kaynaktaki hata diğer kaynakların analizini durdurmaz."""
        try:
            result = self._analyze_source(title, logs, model)
        except Exception as exc:
            logger.exception("%s kaynağı analiz edilemedi", title)
            self._errors = {**self._errors, title: str(exc) or type(exc).__name__}
            self._broker.publish("source_error", title=title, error=self._errors[title])
            return
        self._results = {**self._results, title: result}
        self._broker.publish("source_complete", title=title, result=result)

    @staticmethod
    def _analyze_source(title, logs, model):
        from ml import training_progress

        anomalies, recommendations = [], []
        training = training_progress(logs)
        training["ready"] = title in model.source_models
        if training["ready"]:
            anomalies = _build_anomalies(logs, model.predict_batch(title, logs))
            _add_feedback_opinions(model, anomalies)
            _apply_feedback_to_anomalies(anomalies)
            recommendations = _build_ban_recommendations(anomalies, model.predict_addresses(title, logs))
        return {
            "title": title,
            "training": training,
            "ml_anomalies": anomalies[:MAX_ANOMALIES],
            "ml_anomaly_count": len(anomalies),
            "ban_recommendations": recommendations[:MAX_BAN_RECOMMENDATIONS],
        }
