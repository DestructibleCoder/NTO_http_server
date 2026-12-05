#!/usr/bin/env python3
"""Многопоточный HTTP-прокси с балансировкой нагрузки на бэкенды.

Поддерживаемые эндпоинты:
  * POST /register   — регистрация бэкенда (не более 10 записей);
  * POST /unregister — снятие бэкенда с регистрации;
  * /handle          — пересылка запроса на выбранный бэкенд
                       (исходный метод и тело запроса сохраняются);
  * GET  /status     — отладочный endpoint: список бэкендов и счётчиков.

Зависимости: только стандартная библиотека Python 3.9+.
"""

from __future__ import annotations

import http.client
import json
import os
import random
import socket
import sys
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional, Tuple

# ---------------------------------------------------------------------------
# Константы
# ---------------------------------------------------------------------------

MAX_BACKENDS = 10  # максимально допустимое число бэкендов в реестре
MAX_BODY_BYTES = 1024 * 1024  # ограничение на размер тела запроса — 1 МиБ
DEFAULT_BACKEND_TIMEOUT = 5.0  # таймаут обращения к бэкенду, секунд
DEFAULT_CONTENT_TYPE = "application/json"  # Content-Type, если клиент его не прислал

# Ошибки соединения с бэкендом, при которых бэкенд считается недоступным.
BACKEND_FAILURES = (
    ConnectionError,
    socket.timeout,
    TimeoutError,
    OSError,
    http.client.HTTPException,
)


# ---------------------------------------------------------------------------
# Реестр бэкендов
# ---------------------------------------------------------------------------


class BackendRegistry:
    """Потокобезопасный реестр бэкендов (максимум 10 записей).

    Каждая запись — словарь вида {"id", "url", "requests_count"}.
    Все операции выполняются под одним lock; сетевой I/O под lock не выполняется.
    """

    def __init__(self, max_backends: int = MAX_BACKENDS) -> None:
        self._lock = threading.Lock()
        self._backends: List[Dict[str, Any]] = []
        self._max_backends = max_backends

    def register(self, backend_id: str, url: str) -> Optional[Tuple[int, str]]:
        """Добавить бэкенд.

        Возвращает None при успехе либо пару (код HTTP, описание ошибки):
        409 — дубликат id, дубликат url или достигнут лимит.
        """
        with self._lock:
            for backend in self._backends:
                if backend["id"] == backend_id:
                    return 409, "Бэкенд с таким id уже зарегистрирован"
                if backend["url"] == url:
                    return 409, "Бэкенд с таким url уже зарегистрирован"
            if len(self._backends) >= self._max_backends:
                return 409, f"Достигнут лимит бэкендов ({self._max_backends})"
            self._backends.append({"id": backend_id, "url": url, "requests_count": 0})
            return None

    def unregister(self, backend_id: str, url: Optional[str] = None) -> bool:
        """Удалить бэкенд по id (и, если задан, совпадающему url).

        Возвращает True, если запись найдена. Передача url не даёт удалить
        чужую запись: бэкенд мог быть перерегистрирован с тем же id,
        но уже с другим url.
        """
        with self._lock:
            for index, backend in enumerate(self._backends):
                if backend["id"] == backend_id and (
                    url is None or backend["url"] == url
                ):
                    del self._backends[index]
                    return True
            return False

    def select_backend(self) -> Optional[Dict[str, Any]]:
        """Выбрать бэкенд с минимальным requests_count (Round-Robin по нагрузке).

        Один проход по списку: находим минимум, собираем все записи,
        равные минимуму, случайную из них выбираем и увеличиваем её счётчик.
        Вложенных циклов по списку бэкендов нет. Возвращает копию записи.
        """
        with self._lock:
            if not self._backends:
                return None
            best_count: Optional[int] = None
            tied: List[Dict[str, Any]] = []
            for backend in self._backends:
                count = backend["requests_count"]
                if best_count is None or count < best_count:
                    best_count = count
                    tied = [backend]
                elif count == best_count:
                    tied.append(backend)
            chosen = random.choice(tied)
            chosen["requests_count"] += 1
            return dict(chosen)

    def snapshot(self) -> List[Dict[str, Any]]:
        """Снять копию всех записей реестра (для GET /status)."""
        with self._lock:
            return [dict(backend) for backend in self._backends]


# ---------------------------------------------------------------------------
# Вспомогательные функции
# ---------------------------------------------------------------------------


def read_port() -> int:
    """Спросить у пользователя порт и проверить диапазон 1..65535."""
    while True:
        try:
            raw = input("Порт прокси-сервера: ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nВвод порта прерван, запуск отменён.", flush=True)
            raise SystemExit(1)
        try:
            port = int(raw)
        except ValueError:
            print("Ошибка: порт должен быть целым числом от 1 до 65535.", flush=True)
            continue
        if not 1 <= port <= 65535:
            print("Ошибка: порт должен быть в диапазоне от 1 до 65535.", flush=True)
            continue
        return port


def backend_timeout() -> float:
    """Таймаут обращения к бэкенду из переменной PROXY_BACKEND_TIMEOUT."""
    raw = os.environ.get("PROXY_BACKEND_TIMEOUT", "").strip()
    if not raw:
        return DEFAULT_BACKEND_TIMEOUT
    try:
        value = float(raw)
    except ValueError:
        return DEFAULT_BACKEND_TIMEOUT
    return value if value > 0 else DEFAULT_BACKEND_TIMEOUT


def is_valid_backend_url(url: str) -> bool:
    """Проверка URL бэкенда: только http/https, валидный порт и «чистый» хост.

    Отклоняются пробелы/управляющие символы, отсутствие hostname и
    некорректный порт (например, :abc или :99999). Любая ошибка разбора
    (в том числе ValueError при обращении к parts.port) даёт False,
    а не исключение.
    """
    if not isinstance(url, str) or not url:
        return False
    if url != url.strip():
        return False
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in url):
        return False
    try:
        parts = urllib.parse.urlsplit(url)
        hostname = parts.hostname
        port = parts.port  # ValueError для не-числового порта и для > 65535
    except ValueError:
        return False
    if parts.scheme not in ("http", "https"):
        return False
    if not hostname:
        return False
    if port is not None and not 1 <= port <= 65535:
        return False
    return True


def is_non_empty_string(value: Any) -> bool:
    """Проверка, что значение — непустая строка."""
    return isinstance(value, str) and bool(value.strip())


def forward_request(
    backend: Dict[str, Any],
    method: str,
    body: bytes,
    content_type: str,
    timeout: float,
) -> Tuple[int, bytes, Optional[str]]:
    """Переслать запрос выбранному бэкенду на путь /handle.

    Возвращает (код статуса, байты тела, Content-Type ответа).
    Исключения из BACKEND_FAILURES пробрасываются вызывающему коду.
    """
    parts = urllib.parse.urlsplit(backend["url"])
    target = f"{parts.path.rstrip('/')}/handle"  # URL бэкенда + "/handle"
    if parts.query:
        target = f"{target}?{parts.query}"  # сохраняем строку запроса из URL
    headers = {"Content-Type": content_type}
    if parts.scheme == "https":
        connection: http.client.HTTPConnection = http.client.HTTPSConnection(
            parts.netloc, timeout=timeout
        )
    else:
        connection = http.client.HTTPConnection(parts.netloc, timeout=timeout)
    try:
        connection.request(method=method, url=target, body=body, headers=headers)
        response = connection.getresponse()
        data = response.read()
        return response.status, data, response.getheader("Content-Type")
    finally:
        connection.close()


# ---------------------------------------------------------------------------
# HTTP-обработчик
# ---------------------------------------------------------------------------


class ProxyRequestHandler(BaseHTTPRequestHandler):
    """Обработчик запросов прокси-сервера."""

    # Печать логов в stdout, чтобы не смешивать их с stderr.
    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        print(f"[Прокси] {self.address_string()} {format % args}", flush=True)

    # -- низкоуровневые помощники ----------------------------------------

    def _read_body(self) -> Optional[bytes]:
        """Прочитать тело запроса, ограничив его 1 МиБ.

        Transfer-Encoding с «chunked» отклоняется ответом 411, а присутствующий,
        но нечисловой или отрицательный Content-Length — ответом 400: тело при
        этом не читается и не пересылается. Отсутствующий Content-Length
        означает пустое тело (без ошибок). Если Content-Length превышает
        1 МиБ, тело НЕ читается и НЕ усекается: отправляется 413, соединение
        закрывается, возвращается None (ответ уже отправлен).
        """
        transfer_encoding = self.headers.get("Transfer-Encoding")
        if transfer_encoding is not None and "chunked" in transfer_encoding.lower():
            self._send_json(
                411,
                {"error": "Передача chunked не поддерживается, укажите Content-Length"},
                extra_headers={"Connection": "close"},
            )
            return None
        raw_length = self.headers.get("Content-Length")
        if raw_length is None:
            return b""  # заголовка нет — тело считается пустым
        try:
            length = int(raw_length)
        except ValueError:
            length = -1  # нечисловое значение — некорректный заголовок
        if length < 0:
            self._send_json(
                400,
                {"error": "Некорректный заголовок Content-Length"},
                extra_headers={"Connection": "close"},
            )
            return None
        if length == 0:
            return b""
        if length > MAX_BODY_BYTES:
            self._send_too_large()
            return None
        return self.rfile.read(min(length, MAX_BODY_BYTES))

    def _send_too_large(self) -> None:
        """413 без чтения тела; соединение закрывается (Connection: close)."""
        body = json.dumps(
            {"error": f"Тело запроса слишком велико (максимум {MAX_BODY_BYTES} байт)"},
            ensure_ascii=False,
        ).encode("utf-8")
        self.send_response(413)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def _send_json(
        self,
        status: int,
        payload: Dict[str, Any],
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> None:
        """Отправить JSON-ответ с указанным статусом."""
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        if extra_headers:
            for name, value in extra_headers.items():
                self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":  # у HEAD тела нет
            self.wfile.write(body)

    def _read_json_object(self) -> Optional[Dict[str, Any]]:
        """Прочитать тело как JSON-объект; при ошибке ответить 400 и вернуть None."""
        raw = self._read_body()
        if raw is None:
            return None  # ответ (413) уже отправлен, тело не читалось
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            self._send_json(400, {"error": "Некорректный JSON в теле запроса"})
            return None
        if not isinstance(data, dict):
            self._send_json(400, {"error": "Тело запроса должно быть JSON-объектом"})
            return None
        return data

    def _request_path(self) -> str:
        """Путь запроса без строки запроса (?...)."""
        return urllib.parse.urlsplit(self.path).path

    # -- маршруты ---------------------------------------------------------

    def _dispatch(self) -> None:
        """Единый маршрутизатор для POST/PUT/DELETE/PATCH/OPTIONS.

        * /handle — пересылка на бэкенд с исходным методом и телом;
        * /register и /unregister — только POST, иначе 405 с Allow: POST;
        * неизвестный путь — 404.
        """
        path = self._request_path()
        if path == "/handle":
            self._handle_proxy()
            return
        if path in ("/register", "/unregister"):
            if self.command != "POST":
                self._send_json(
                    405,
                    {"error": "Метод не поддерживается"},
                    extra_headers={"Allow": "POST"},
                )
                return
            if path == "/register":
                self._handle_register()
            else:
                self._handle_unregister()
            return
        self._send_json(404, {"error": "Не найдено"})

    def do_GET(self) -> None:
        path = self._request_path()
        if path == "/status":
            self._handle_status()
        elif path == "/handle":
            self._handle_proxy()
        else:
            self._send_json(404, {"error": "Не найдено"})

    def do_POST(self) -> None:
        self._dispatch()

    do_PUT = do_DELETE = do_PATCH = do_OPTIONS = do_POST

    # HEAD не поддерживается — отвечаем единым JSON-405 (тело не пересылаем).
    def do_HEAD(self) -> None:
        if self._request_path() in ("/register", "/unregister"):
            allow = "POST"
        else:
            allow = "GET, POST, PUT, DELETE, PATCH, OPTIONS"
        self._send_json(
            405,
            {"error": "Метод не поддерживается"},
            extra_headers={"Allow": allow},
        )

    # -- реализации эндпоинтов --------------------------------------------

    def _handle_register(self) -> None:
        """POST /register: добавить бэкенд в реестр."""
        payload = self._read_json_object()
        if payload is None:
            return
        backend_id = payload.get("id")
        url = payload.get("url")
        if isinstance(backend_id, str):
            backend_id = backend_id.strip()  # убираем пробелы по краям до валидации
        if not is_non_empty_string(backend_id) or not is_non_empty_string(url):
            self._send_json(
                400, {"error": "Поля 'id' и 'url' должны быть непустыми строками"}
            )
            return
        if not is_valid_backend_url(url):
            self._send_json(
                400,
                {
                    "error": "Поле 'url' должно быть корректным URL со схемой http или https"
                },
            )
            return
        error = self.server.registry.register(backend_id, url)
        if error is not None:
            status, message = error
            self._send_json(status, {"error": message})
            return
        self._send_json(200, {"status": "ok"})

    def _handle_unregister(self) -> None:
        """POST /unregister: удалить бэкенд по id."""
        payload = self._read_json_object()
        if payload is None:
            return
        backend_id = payload.get("id")
        if isinstance(backend_id, str):
            backend_id = backend_id.strip()  # убираем пробелы по краям до валидации
        if not is_non_empty_string(backend_id):
            self._send_json(
                400, {"error": "Поле 'id' обязательно и должно быть непустой строкой"}
            )
            return
        if not self.server.registry.unregister(backend_id):
            self._send_json(404, {"error": "Бэкенд с таким id не найден"})
            return
        self._send_json(200, {"status": "ok"})

    def _handle_status(self) -> None:
        """GET /status: отладочный список бэкендов и счётчиков запросов."""
        backends = self.server.registry.snapshot()
        self._send_json(200, {"backends": backends})

    def _handle_proxy(self) -> None:
        """Переслать запрос на бэкенд, выбрав его по минимальной нагрузке.

        Цикл продолжается, пока бэкенд не ответит или реестр не опустеет.
        Сетевой I/O выполняется без удержания lock реестра.
        """
        registry = self.server.registry
        body = self._read_body()
        if body is None:
            return  # ответ 413 уже отправлен, тело не читалось
        content_type = self.headers.get("Content-Type") or DEFAULT_CONTENT_TYPE
        timeout = backend_timeout()
        while True:
            backend = registry.select_backend()
            if backend is None:
                # Реестр пуст: ни на старте, ни после удаления недоступных.
                self._send_json(503, {"error": "Нет доступных бэкендов"})
                return
            try:
                status, data, response_type = forward_request(
                    backend, self.command, body, content_type, timeout
                )
            except BACKEND_FAILURES as exc:
                # Бэкенд недоступен — убираем из реестра (сверяем id И url,
                # чтобы не удалить перерегистрированный бэкенд) и пробуем далее.
                registry.unregister(backend["id"], backend["url"])
                print(
                    f"[Прокси] Бэкенд {backend['id']} ({backend['url']}) "
                    f"недоступен: {exc}; удаляем из реестра",
                    flush=True,
                )
                continue
            self._relay_response(status, data, response_type)
            return

    def _relay_response(
        self, status: int, data: bytes, content_type: Optional[str]
    ) -> None:
        """Переслать клиенту статус, тело и Content-Type ответа бэкенда."""
        self.send_response(status)
        if content_type:
            self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if data:
            self.wfile.write(data)


# ---------------------------------------------------------------------------
# Точка входа
# ---------------------------------------------------------------------------


class ProxyHTTPServer(ThreadingHTTPServer):
    """HTTP-сервер прокси: демонические потоки и тихая обработка обрывов.

    socketserver вызывает handle_error на СЕРВЕРЕ (не на обработчике),
    поэтому подавление traceback для отключившихся клиентов делается здесь.
    """

    daemon_threads = True  # потоки-обслуживатели — демонические

    def handle_error(self, request: Any, client_address: Any) -> None:
        exc = sys.exc_info()[1]
        if isinstance(exc, (BrokenPipeError, ConnectionResetError)):
            print(
                f"[Прокси] Клиент {client_address} отключился: {exc}",
                flush=True,
            )
            return
        super().handle_error(request, client_address)


def main() -> None:
    """Запустить прокси-сервер на указанном порту (0.0.0.0)."""
    port = read_port()
    try:
        server = ProxyHTTPServer(("0.0.0.0", port), ProxyRequestHandler)
    except OSError as exc:
        print(
            f"Не удалось занять порт {port} на адресе 0.0.0.0: {exc}",
            file=sys.stderr,
        )
        raise SystemExit(1)
    server.registry = BackendRegistry()  # type: ignore[attr-defined]
    print(f"Прокси-сервер запущен на порту {port} (0.0.0.0)", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nПолучен Ctrl+C, останавливаем прокси-сервер...", flush=True)
    finally:
        server.server_close()
        print("Прокси-сервер остановлен.", flush=True)


if __name__ == "__main__":
    main()
