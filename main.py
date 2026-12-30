# Programın giriş noktası: "python main.py" web sunucusunu başlatır.
import uvicorn

from config import HOST, PORT
from web.app import app


# Bu blok yalnızca dosya doğrudan çalıştırılınca işler, import edilince işlemez.
if __name__ == "__main__":
    # Açık SSE bağlantıları Ctrl+C sonrasında kapanışı bekletmesin.
    uvicorn.run(app, host=HOST, port=PORT, timeout_graceful_shutdown=3)
