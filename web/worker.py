"""ML işlerini kısa ömürlü bir alt süreçte çalıştırır.

scikit-learn ve scipy yüklenince yaklaşık 100 MB bellek kaplar ve Python bunu süreç
bitene kadar geri vermez. Bu kütüphaneler yalnızca burada, iş bitince kapanan süreçte
yüklenir; web sunucusu küçük kalır.

Protokol: istek stdin'den tek JSON olarak okunur, olaylar stdout'a satır satır JSON yazılır.
"""

import json
import logging
import signal
import subprocess
import sys
from threading import Lock

from config import BASE_DIR

from .analysis import AnalysisRunner
from .live_logs import load_live_logs

logger = logging.getLogger(__name__)
# Aynı anda en fazla bir ML süreci çalışır; bellek kullanımları üst üste binmez.
_worker_lock = Lock()


def stream_worker(job, **payload):
    """Alt süreci başlatır ve ürettiği olayları sırayla verir."""
    with _worker_lock:
        with subprocess.Popen(
            [sys.executable, "-m", "web.worker"],
            cwd=BASE_DIR,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
            encoding="utf-8",
        ) as process:
            try:
                json.dump({"job": job, **payload}, process.stdin)
                process.stdin.close()
                for line in process.stdout:
                    yield json.loads(line)
            except BaseException:
                process.kill()
                raise
        if process.returncode:
            raise RuntimeError(f"ML süreci beklenmedik biçimde durdu (kod {process.returncode})")


def run_job(job, **payload):
    """Tek sonuç döndüren işler için kısayol."""
    result = None
    for event in stream_worker(job, **payload):
        result = event["result"]
    return result


def train_feedback(items):
    return run_job("feedback", items=items)


def data_quality(db_path, titles=None):
    return run_job("quality", db_path=str(db_path), titles=titles)


class WorkerAnalysisRunner(AnalysisRunner):
    """AnalysisRunner ile aynı arayüz; analiz alt süreçte yapılır, sonuçlar burada saklanır."""

    def _execute(self, retrain):
        completed = False
        for event in stream_worker(
            "analyze",
            db_path=str(self._db_path),
            titles=self._titles(),
            model_path=str(self._model_path) if self._model_path else None,
            feedback=self._feedback(),
            findings=self._findings(),
            retrain=retrain,
        ):
            event_type = event.pop("type")
            if event_type == "analysis_complete":
                completed = True
                continue
            if event_type == "analysis_error":
                self._fatal_error = event["error"]
                continue
            if event_type == "source_complete":
                self._results = {**self._results, event["title"]: event["result"]}
            elif event_type == "source_error":
                self._errors = {**self._errors, event["title"]: event["error"]}
            elif event_type == "finding_opinions":
                self._opinions = event["items"]
            self._broker.publish(event_type, **event)
        if not completed and not self._fatal_error:
            raise RuntimeError("ML süreci analizi tamamlamadan kapandı")


class _StdoutBroker:
    def __init__(self, stream):
        self._stream = stream

    def publish(self, event_type, **data):
        json.dump({"type": event_type, **data}, self._stream, ensure_ascii=False)
        self._stream.write("\n")
        self._stream.flush()


def _measure_quality(db_path, titles):
    from ml import LogAnomalyModel

    logs_by_source = load_live_logs(db_path, titles)
    return {
        "quality": LogAnomalyModel.quality_metrics([log for logs in logs_by_source.values() for log in logs]),
        "drift": LogAnomalyModel.drift_over_time(logs_by_source),
    }


def main():
    # Ctrl+C tüm süreç grubuna gider; işçi elindeki işi bitirip kendisi kapanır.
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    sys.stdin.reconfigure(encoding="utf-8")
    sys.stdout.reconfigure(encoding="utf-8")
    # stdout protokole ayrılmıştır; kütüphanelerin yazdıkları stderr'e gider.
    broker = _StdoutBroker(sys.stdout)
    sys.stdout = sys.stderr

    request = json.load(sys.stdin)
    if request["job"] == "analyze":
        runner = AnalysisRunner(
            request["db_path"], broker, request["model_path"],
            feedback=lambda: request["feedback"],
            titles=lambda: request["titles"],
            findings=lambda: request["findings"],
        )
        runner.try_start()
        runner.run(request["retrain"])
    elif request["job"] == "quality":
        broker.publish("result", result=_measure_quality(request["db_path"], request["titles"]))
    elif request["job"] == "feedback":
        from ml import LogAnomalyModel

        model = LogAnomalyModel().train_supervised(request["items"])
        broker.publish("result", result=model.last_metrics)
    else:
        raise ValueError(f"Bilinmeyen iş: {request['job']}")


if __name__ == "__main__":
    main()
