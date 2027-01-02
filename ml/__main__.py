"""Modeli biriken canlı loglarla yeniden eğitip kaydeder: python -m ml"""

from config import MODEL_FILE, TELEMETRY_DB_FILE
from web.live_logs import load_live_logs

from .model import LogAnomalyModel

model = LogAnomalyModel(MODEL_FILE).train(load_live_logs(TELEMETRY_DB_FILE))
if model.source_models:
    print(f"{', '.join(model.source_models)}: {model.trained_rows} satır ile eğitildi: {model.model_path}")
else:
    print("Henüz hiçbir kaynakta yeterli canlı kayıt yok; model eğitilmedi.")
