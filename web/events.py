"""Analiz olaylarını bağlı tüm tarayıcılara dağıtan SSE yayıncısı."""

import asyncio
import json
from threading import Lock

# Bir istemci için bekletilen en fazla olay sayısı ve boşta gönderilen "ping" aralığı.
SUBSCRIBER_QUEUE_SIZE = 1000
KEEPALIVE_SECONDS = 15


def _encode(event_type, **data):
    return json.dumps({"type": event_type, **data}, ensure_ascii=False)


class EventBroker:
    """Her istemciye ayrı kuyruk verir; böylece her olay her istemciye ulaşır."""

    def __init__(self):
        # Her abone, (olay döngüsü, kuyruk) ikilisidir: bağlı her tarayıcı sekmesi bir abonedir.
        self._subscribers = set()
        self._lock = Lock()
        self._closed = False

    def publish(self, event_type, **data):
        """Herhangi bir iş parçacığından çağrılabilir."""
        with self._lock:
            if self._closed or not self._subscribers:
                return
            # Kopya üzerinde gezilir; döngü sırasında abone eklenip çıkarılması sorun yaratmaz.
            subscribers = list(self._subscribers)
        payload = _encode(event_type, **data)
        for subscriber in subscribers:
            loop, queue = subscriber
            try:
                # Analiz başka iş parçacığında çalışır; asyncio kuyruğuna doğrudan yazmak güvenli
                # değildir, bu yüzden ekleme işi olay döngüsüne devredilir.
                loop.call_soon_threadsafe(self._offer, queue, payload)
            except RuntimeError:  # İstemcinin olay döngüsü kapanmış.
                self._remove(subscriber)

    @staticmethod
    def _close_queue(queue):
        while not queue.empty():
            queue.get_nowait()
        queue.put_nowait(None)

    def close(self):
        with self._lock:
            if self._closed:
                return
            self._closed = True
            subscribers = list(self._subscribers)
        for subscriber in subscribers:
            loop, queue = subscriber
            try:
                loop.call_soon_threadsafe(self._close_queue, queue)
            except RuntimeError:
                self._remove(subscriber)

    @staticmethod
    def _offer(queue, payload):
        if queue.full():
            # Geride kalan istemci eksik olay görmek yerine durumu baştan yükler.
            while not queue.empty():
                queue.get_nowait()
            payload = _encode("resync")
        queue.put_nowait(payload)

    def _remove(self, subscriber):
        with self._lock:
            self._subscribers.discard(subscriber)

    async def stream(self):
        """Tek bir istemci için SSE metni üretir."""
        queue = asyncio.Queue(maxsize=SUBSCRIBER_QUEUE_SIZE)
        subscriber = (asyncio.get_running_loop(), queue)
        with self._lock:
            if self._closed:
                return
            self._subscribers.add(subscriber)
        try:
            yield ": connected\n\n"
            while True:
                try:
                    payload = await asyncio.wait_for(queue.get(), timeout=KEEPALIVE_SECONDS)
                    if payload is None:
                        return
                    # SSE biçimi: her olay "data: " ile başlar ve boş bir satırla biter.
                    yield f"data: {payload}\n\n"
                except asyncio.TimeoutError:
                    yield ": ping\n\n"
        # Sekme kapanınca abone silinir; yoksa kuyruklar bellekte birikirdi.
        finally:
            self._remove(subscriber)
