"""Modeli komut satırından yeniden eğitir: python -m ml"""

from config import LOG_FILES

from .model import LogAnomalyModel

model = LogAnomalyModel().train(LOG_FILES)
print(f"{model.trained_rows} satır ile eğitildi: {model.model_path}")
