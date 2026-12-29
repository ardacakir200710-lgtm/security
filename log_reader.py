from contextlib import ExitStack
import inspect
from pathlib import Path
import sys
import time


def _ensure_called_from_main():
    # Çağrı yığınına (call stack) bakarak bu modülü çağıran dosyayı kontrol eder.
    # f_back -> read_logs(), onun bir üstü f_back.f_back -> asıl çağıran dosya.
    frame = inspect.currentframe()
    caller = None
    try:
        caller = frame.f_back.f_back if frame and frame.f_back else None
        caller_file = caller.f_code.co_filename if caller else ""
        # main.py dışındaki bir dosyadan çağrılırsa çalışmayı reddet
        if Path(caller_file).name != "main.py":
            raise PermissionError(
                "log_reader.py sadece main.py tarafindan calistirilabilir."
            )
    finally:
        # Bellek sızıntısını (referans döngüsünü) önlemek için frame referanslarını temizle
        del caller
        del frame


def _iter_logs(log_files, follow=False, poll_interval=0.5):
    # ExitStack: açılan tüm dosyaların işlem bitince veya Ctrl+C'de otomatik kapanmasını sağlar
    with ExitStack() as stack:
        open_files = []
        for log_type, filepath in log_files.items():
            path = Path(filepath)
            # Dosya yoksa programı durdurmak yerine uyarı ver ve diğer dosyalara devam et
            if not path.is_file():
                print(f"[UYARI] Log dosyasi bulunamadi: {filepath}")
                continue
            # errors="replace": bozuk karakter içeren satırlarda çökmesini önler
            file_obj = stack.enter_context(
                open(path, "r", encoding="utf-8", errors="replace")
            )
            open_files.append((log_type, path, file_obj))

        # 1. Aşama: Dosyalarda halihazırda var olan tüm satırları sırayla üret (yield)
        for log_type, _, file_obj in open_files:
            for line in file_obj:
                yield log_type, line

        # Canlı takip kapalıysa veya açık dosya yoksa burada bitir
        if not follow or not open_files:
            return

        # 2. Aşama: Canlı takip modu (yeni eklenen satırları sürekli kontrol et)
        print("\n[TAKIP] Log dosyalari canli izleniyor... (Durdurmak icin Ctrl+C)")
        while True:
            has_new_line = False
            for log_type, path, file_obj in open_files:
                try:
                    current_size = path.stat().st_size
                except OSError:
                    continue

                # Dosya küçüldüyse (truncate / log rotation) okuma imlecini başa sar
                if current_size < file_obj.tell():
                    file_obj.seek(0)

                # Son kalınan yerden itibaren eklenen tüm yeni satırları oku
                while True:
                    line = file_obj.readline()
                    if not line:
                        break
                    has_new_line = True
                    yield log_type, line

            # Yeni satır yoksa işlemciyi yormamak için kısa süre bekle
            if not has_new_line:
                time.sleep(poll_interval)


def read_logs(log_files, follow=False, poll_interval=0.5):
    # Önce çağıranın main.py olduğunu doğrula, sonra satır üreten generator'ü döndür
    _ensure_called_from_main()
    return _iter_logs(log_files, follow=follow, poll_interval=poll_interval)


# Doğrudan "python log_reader.py" şeklinde çalıştırılmasını engelle
if __name__ == "__main__":
    print(
        "log_reader.py dogrudan calistirilamaz. "
        "Lutfen main.py dosyasini calistirin."
    )
    sys.exit(1)
