"""Modeli yeniden eğitip kaydeder; sonraki analizler bu modeli kullanır: python -m ml"""

from config import LOG_FILES, MODEL_FILE

from .model import LogAnomalyModel

model = LogAnomalyModel(MODEL_FILE).train(LOG_FILES)
print(f"{model.trained_rows} satır ile eğitildi ve kaydedildi: {model.model_path}")
