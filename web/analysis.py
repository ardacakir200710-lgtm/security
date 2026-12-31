"""Log kaynaklarını analiz eder, sonuçları saklar ve ilerlemeyi yayınlar."""

import logging
from datetime import timedelta
from pathlib import Path
from threading import Lock

from detector import FAILED_EVENTS, Detector, is_suspicious, mitre_for_event
from ip_utils import is_public_ip
from parser import parse_line

logger = logging.getLogger(__name__)

# Tarayıcıya en fazla her %5'te bir ilerleme bildirilir; listelerin üst sınırları
# yanıtın gereksiz büyümesini önler.
PROGRESS_STEP_PERCENT = 5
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


def build_security_report(source_title, logs, detector):
    """Şüpheli olayları (servis, uzak adres, olay türü) bazında özetler."""
    grouped = {}
    for log in logs:
        event = log["event"]
        if not is_suspicious(event):
            continue
        # failed_login ve authentication_failure aynı anlama gelir, raporda birleştirilir.
        event_type = "failed_login" if event in FAILED_EVENTS else event
        remote = log["ip"] or log["remote_host"]
        # Her (servis, adres, olay) üçlüsü için tek özet tutulur: toplam sayı ve en son kayıt.
        group = grouped.setdefault((log["service"], remote, event_type), {"count": 0, "latest": log})
        group["count"] += log["repeat"]
        if event_type == "failed_login":
            interval_start = log["timestamp"].replace(
                minute=log["timestamp"].minute // 5 * 5,
                second=0,
                microsecond=0,
            )
            interval_end = interval_start + timedelta(minutes=4)
            interval = (
                f"{interval_start:%Y-%m-%d %H:%M} - "
                f"{interval_end:%H:%M}"
            )
            attempts = group.setdefault("attempts_by_interval", {})
            attempts[interval] = attempts.get(interval, 0) + log["repeat"]
            group.setdefault("activities", []).append({
                "timestamp": _format_timestamp(log["timestamp"]),
                "username": log.get("username"),
                "attempts": log["repeat"],
                "message": log["message"],
            })
        if log["timestamp"] > group["latest"]["timestamp"]:
            group["latest"] = log

    reconnaissance_ips = {
        alert["ip"] for alert in detector.rule_alerts if alert["type"] == "ssh_reconnaissance"
    }
    report = []
    for (service, remote, event), group in grouped.items():
        latest = group["latest"]
        # Aynı adres için brute-force alarmı varsa satırın türü ve önemi yükseltilir.
        alarm = detector.brute_force_alarms.get((service, remote)) if event == "failed_login" else None
        event_types = {key[2] for key in grouped if key[0] == service and key[1] == remote}
        if remote in reconnaissance_ips:
            event_types.add("ssh_reconnaissance")
        if not is_reportable(event, group["count"], event_types, alarm is not None):
            continue
        mitre = mitre_for_event(event)
        base_severity = alarm["severity"] if alarm else SEVERITY_BY_LEVEL.get(latest["level"], "medium")
        risk_score, severity = score_finding(
            base_severity, group["count"], source_title,
            len(event_types),
        )
        item = {
            "type": "BRUTE_FORCE" if alarm else event,
            "severity": severity,
            "risk_score": risk_score,
            "mitre": mitre,
            "source": source_title,
            "service": service,
            "ip": latest["ip"],
            "remote_host": latest["remote_host"],
            "count": group["count"],
            "timestamp": _format_timestamp(latest["timestamp"]),
            "message": latest["message"],
        }
        if alarm:
            item["attempts_in_window"] = alarm["attempts"]
            item["window_seconds"] = int(detector.window.total_seconds())
        if event == "failed_login" and alarm:
            item["attempts_by_interval"] = [
                {"interval": interval, "count": count}
                for interval, count in sorted(
                    group["attempts_by_interval"].items(),
                    key=lambda entry: (-entry[1], entry[0]),
                )[:5]
            ]
            item["activities"] = sorted(group["activities"], key=lambda activity: activity["timestamp"])
        report.append(item)
    report.extend(detector.rule_alerts)
    return report


def _build_anomalies(numbered_logs, predictions):
    """Anomalileri en yüksek skordan başlayarak sıralar."""
    anomalies = [
        {
            "line": line_number,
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
        for (line_number, log), prediction in zip(numbered_logs, predictions)
        if prediction["is_anomaly"]
    ]
    return sorted(anomalies, key=lambda item: item["score"], reverse=True)


def _add_feedback_opinions(model, items, service_of):
    """Kayıtlara, kullanıcı geri bildirimiyle eğitilmiş modelin görüşünü "feedback" alanıyla ekler."""
    by_service = {}
    for item in items:
        by_service.setdefault(service_of(item), []).append(item)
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


def _build_ban_recommendations(anomalies, suspicious_addresses, detector):
    """Ban önerilerini üç kaynaktan toplar; aynı IP'nin nedenleri tek öneride birleşir."""
    by_ip = {}

    def add(ip, reason, score=None, confirmed=False):
        # Alan adları banlanamaz; iç ağ adreslerini banlamak ise kendi sistemlerimizi keser.
        if not is_public_ip(ip):
            return
        item = by_ip.setdefault(ip, {"ip": ip, "confirmed": False, "score": 0.0, "reasons": []})
        item["confirmed"] = item["confirmed"] or confirmed
        item["score"] = max(item["score"], score or 0.0)
        item["reasons"].append(reason)

    # 1) Kural motorunun kesin bulguları
    window_seconds = int(detector.window.total_seconds())
    for (_, address), alarm in detector.brute_force_alarms.items():
        add(address, f"Brute-force: {window_seconds} sn içinde {alarm['attempts']} deneme", confirmed=True)
    # 2) Adres modeli: olağandışı yoğun IP'ler
    for address, score in suspicious_addresses.items():
        add(address, f"ML: olağandışı IP davranışı (%{score * 100:.0f})", score)
    # 3) Satır modeli: IP başına yalnızca en yüksek skorlu satır (liste skora göre sıralıdır)
    seen = set()
    for item in anomalies:
        if item["ban_recommended"] and item["ip"] not in seen:
            seen.add(item["ip"])
            add(item["ip"], f"ML: nadir log satırı (%{item['score'] * 100:.0f})", item["score"])

    # Kesin bulgular önce gelir, sonra ML skoru yüksek olanlar.
    return sorted(by_ip.values(), key=lambda item: (item["confirmed"], item["score"]), reverse=True)


class AnalysisRunner:
    def __init__(self, log_files, broker, model_path=None, feedback=list):
        # broker olayları tarayıcılara iletir; model ilk analizde yüklenir ve sonra tekrar kullanılır.
        # feedback, güncel geri bildirim kayıtlarını döndüren bir fonksiyondur.
        self._log_files = log_files
        self._broker = broker
        self._model_path = model_path
        self._feedback = feedback
        self._model = None
        # Kilit, aynı anda yalnızca bir analiz çalışmasını sağlar.
        self._lock = Lock()
        # Sonuçlar yerinde değiştirilmez, her seferinde yeni sözlük atanır; böylece
        # /api/status başka iş parçacığında yarım güncellenmiş veri okumaz.
        self._results = {}
        self._errors = {}
        self._fatal_error = None

    def status(self):
        return {
            "running": self._lock.locked(),
            "source_titles": list(self._log_files),
            "sources": self._results,
            "errors": self._errors,
            "analysis_error": self._fatal_error,
        }

    def try_start(self):
        """Analiz hakkını alır; True dönerse ardından run() mutlaka çağrılmalıdır."""
        # blocking=False: kilit doluysa beklemeden False döner.
        return self._lock.acquire(blocking=False)

    def run(self, retrain=False):
        try:
            self._results, self._errors, self._fatal_error = {}, {}, None
            self._broker.publish("analysis_start")
            model = self._get_model(retrain).train_supervised(self._feedback())
            for title, (log_type, path) in self._log_files.items():
                self._run_source(title, log_type, path, model)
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

    def _get_model(self, retrain):
        # Ağır ML kütüphaneleri yalnızca analiz yapan süreçte yüklenir (bkz. web/worker.py).
        from ml import LogAnomalyModel, ModelLoadError

        # Kayıtlı model yalnızca aynı loglarla eğitildiyse kullanılır; değilse yeniden eğitilir.
        if self._model is None or retrain:
            model = LogAnomalyModel(self._model_path)
            try:
                if retrain:
                    raise ModelLoadError("Yeniden eğitim istendi")
                model.load(self._log_files)
            except ModelLoadError as exc:
                logger.info("Model eğitiliyor: %s", exc)
                model.train(self._log_files, save=False)
                if self._model_path:
                    try:
                        model.save()
                    except OSError:  # Disk dolu ya da dosya kilitli: analiz bellekteki modelle sürer.
                        logger.warning("Model kaydedilemedi", exc_info=True)
            self._model = model
        return self._model

    def _run_source(self, title, log_type, path, model):
        """Bir kaynaktaki hata diğer kaynakların analizini durdurmaz."""
        try:
            result = self._analyze_source(title, log_type, Path(path), model)
        except Exception as exc:
            logger.exception("%s kaynağı analiz edilemedi", title)
            self._errors = {**self._errors, title: str(exc) or type(exc).__name__}
            self._broker.publish("source_error", title=title, error=self._errors[title])
            return
        self._results = {**self._results, title: result}
        self._broker.publish("source_complete", title=title, result=result)

    def _analyze_source(self, title, log_type, path, model):
        # Her kaynak kendi boş dedektörüyle başlar; sayaçlar kaynaklar arasında karışmaz.
        detector = Detector()
        numbered_logs = []
        unmatched_count = 0
        for line_number, line in enumerate(self._read_lines(title, path, numbered_logs), start=1):
            log = parse_line(log_type, line)
            # Biçimi tanınmayan satırlar sayılır ama analiz edilmez.
            if log is None:
                unmatched_count += 1
                continue
            detector.analyze(log)
            numbered_logs.append((line_number, log))

        # Tüm satırlar okunduktan sonra ML tahmini tek seferde yapılır; satır satır
        # yapmaktan çok daha hızlıdır.
        logs = [log for _, log in numbered_logs]
        anomalies = _build_anomalies(numbered_logs, model.predict_batch(log_type, logs))
        services = {line_number: log["service"] for line_number, log in numbered_logs}
        _add_feedback_opinions(model, anomalies, lambda item: services[item["line"]])
        _apply_feedback_to_anomalies(anomalies)
        recommendations = _build_ban_recommendations(
            anomalies, model.predict_addresses(log_type, logs), detector)
        security_report = build_security_report(title, logs, detector)
        # Kural bulguları gizlenmez ve puanları değişmez; model görüşü yalnızca yanında gösterilir.
        _add_feedback_opinions(model, security_report, lambda item: item["service"])
        return {
            "title": title,
            "parsed": len(logs),
            "unmatched": unmatched_count,
            "warning": detector.level_counts["WARNING"],
            "error": detector.level_counts["ERROR"],
            "events": dict(sorted(detector.event_counts.items())),
            "attack_types": dict(sorted(detector.attack_types.items())),
            "security_report": security_report,
            "alarm_count": len(security_report),
            "ml_anomalies": anomalies[:MAX_ANOMALIES],
            "ml_anomaly_count": len(anomalies),
            "ban_recommendations": recommendations[:MAX_BAN_RECOMMENDATIONS],
        }

    def _read_lines(self, title, path, parsed_logs):
        """Satırları okur; ilerlemeyi dosyayı baştan saymadan, okunan bayttan hesaplar."""
        total_bytes = path.stat().st_size
        read_bytes = 0
        next_percent = PROGRESS_STEP_PERCENT
        with path.open("rb") as handle:
            for raw_line in handle:
                # yield, satırları tek tek verir; dosyanın tamamı belleğe alınmaz.
                yield raw_line.decode("utf-8", errors="replace")
                read_bytes += len(raw_line)
                percent = min(100, read_bytes * 100 // total_bytes) if total_bytes else 100
                if percent >= next_percent:
                    self._broker.publish("progress", title=title, percent=percent, parsed=len(parsed_logs))
                    # Bir sonraki bildirim eşiği: örneğin %12'deyken %15.
                    next_percent = percent - percent % PROGRESS_STEP_PERCENT + PROGRESS_STEP_PERCENT
