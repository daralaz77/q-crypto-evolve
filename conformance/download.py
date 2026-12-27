"""Descarga con reintentos. Los servidores de origen responden a veces 429 o 5xx («503 Backend.max_conn reached») y eso tumbaba el CI sin que hubiera ningún
defecto en el código. Los reintentos no relajan nada: quien llama sigue verificando el SHA-256 de lo descargado."""
import http.client
import time
import urllib.error
import urllib.request

ATTEMPTS = 5


def get(url: str, timeout: int = 60, attempts: int = ATTEMPTS, sleep=time.sleep) -> bytes:
    for attempt in range(1, attempts + 1):
        try:
            with urllib.request.urlopen(url, timeout=timeout) as response:  # noqa: S310 (URL fija, https)
                return response.read()
        except urllib.error.HTTPError as exc:  # antes que URLError, que es su clase base
            if (exc.code != 429 and exc.code < 500) or attempt == attempts:
                raise
        except (urllib.error.URLError, http.client.HTTPException, TimeoutError, ConnectionError):
            if attempt == attempts:
                raise
        sleep(2 ** attempt)
    raise ValueError("attempts debe ser al menos 1")
