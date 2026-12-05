#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Бэкенд-сервер задачи FinTech (только стандартная библиотека, Python 3.9+).

Сценарий:
  1. Считывает порт и URL прокси-сервера, проверяет их.
  2. Занимает порт 0.0.0.0:<port> и только после успешного bind
     регистрируется в прокси через POST /register.
  3. Отвечает {"message": "PONG", ...} на POST /handle.
  4. По SIGINT/SIGTERM/Ctrl+C останавливает сервер, закрывает сокет,
     ровно один раз отправляет POST /unregister и завершается с кодом 0
     (ошибка отключения от прокси не меняет код выхода).
"""

import json
import os
import signal
import socket
import sys
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Optional, Tuple
from urllib import error, request
from urllib.parse import urlsplit

# Ограничение на чтение (сброс) тела запроса перед ответом PONG — 1 МиБ.
MAX_DRAIN_BYTES = 1024 * 1024

# Флаг остановки. Обработчики сигналов ТОЛЬКО устанавливают его, поэтому
# не блокируют основной поток и не вызывают server.shutdown() из обработчика
# (такой вызов привёл бы к взаимоблокировке с циклом serve_forever).
stop_event = threading.Event()

# Гарантия того, что POST /unregister будет отправлен ровно один раз.
_unregister_lock = threading.Lock()
_unregister_done = False


def read_port() -> int:
    """Считывает порт бэкенда и проверяет диапазон 1..65535."""
    try:
        raw = input("Порт бэкенда: ").strip()
    except EOFError:
        print(
            "Ввод порта прерван: поток ввода закрыт (EOF), запуск отменён.",
            file=sys.stderr,
        )
        sys.exit(1)
    try:
        port = int(raw)
    except ValueError:
        print(
            f"Некорректный порт {raw!r}: ожидалось целое число от 1 до 65535.",
            file=sys.stderr,
        )
        sys.exit(1)
    if not 1 <= port <= 65535:
        print(f"Порт {port} вне допустимого диапазона 1..65535.", file=sys.stderr)
        sys.exit(1)
    return port


def read_proxy_url() -> str:
    """Считывает URL прокси, снимает завершающие '/' и требует http/https."""
    try:
        raw = input("URL прокси-сервера: ").strip().rstrip("/")
    except EOFError:
        print("URL прокси-сервера не введён.", file=sys.stderr)
        sys.exit(1)
    parsed = urlsplit(raw)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        print(
            f"Некорректный URL прокси {raw!r}: требуется http:// или https://.",
            file=sys.stderr,
        )
        sys.exit(1)
    return raw


def post_json(url: str, payload: dict, timeout: float) -> Tuple[int, str]:
    """Отправляет POST с JSON-телом, возвращает (кодHTTP, тело).

    Ответы 4xx/5xx превращаются в обычный результат (код + тело), а ошибки
    соединения (URLError/OSError) пробрасываются вызывающему коду.
    """
    data = json.dumps(payload).encode("utf-8")
    req = request.Request(
        url,
        data=data,
        method="POST",
        headers={"Content-Type": "application/json"},
    )
    try:
        with request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except error.HTTPError as exc:  # ответ получен, но статус не 2xx
        return exc.code, exc.read().decode("utf-8", "replace")


def describe_error(exc: BaseException) -> str:
    """Человекочитаемая причина сбоя: отказ соединения, таймаут, DNS, URL."""
    reason = exc.reason if isinstance(exc, error.URLError) else exc
    text = str(reason).strip()
    if isinstance(reason, ValueError):
        prefix = "некорректный URL"
    elif isinstance(reason, (socket.timeout, TimeoutError)):
        prefix = "превышено время ожидания (timeout)"
    elif isinstance(reason, ConnectionRefusedError):
        prefix = "соединение отклонено (connection refused)"
    elif isinstance(reason, socket.gaierror):
        prefix = "ошибка DNS"
    elif isinstance(reason, OSError):
        prefix = "сетевая ошибка"
    else:
        prefix = exc.__class__.__name__
    cause = f"{prefix}: {text}" if text else prefix
    return cause


def unregister_from_proxy(proxy_url: str, server_id: str) -> None:
    """Один раз отправляет POST /unregister и печатает результат.

    Любая проблема (недоступен прокси или он вернул ошибку) печатается
    как понятное сообщение, но не меняет код выхода процесса.
    """
    global _unregister_done
    with _unregister_lock:
        if _unregister_done:
            return
        _unregister_done = True  # помечаем до сетевого вызова: повтора не будет
    url = f"{proxy_url}/unregister"
    try:
        status, body = post_json(url, {"id": server_id}, timeout=5.0)
    except (error.URLError, OSError) as exc:
        print(f"Не удалось отключиться от прокси {url}: {describe_error(exc)}")
        return
    if 200 <= status < 300:
        print(
            f"Отключение от прокси прошло успешно (HTTP {status}). "
            f"Ответ прокси: {body or '<пусто>'}"
        )
    else:
        print(f"Прокси ответил ошибкой при отключении: HTTP {status}: {body}")


def _request_path(raw_path: str) -> str:
    """Путь запроса без строки query (?...)."""
    return urlsplit(raw_path).path


class BackendHandler(BaseHTTPRequestHandler):
    """Обработчик запросов бэкенда: POST /handle -> PONG, иначе 404/405."""

    server_version = "FinTechBackend/1.0"

    def _send_json(
        self, status: int, payload: dict, extra_headers: Optional[dict] = None
    ) -> None:
        """Отправляет JSON-ответ с кодом status (тело не пишется для HEAD)."""
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        if extra_headers:
            for name, value in extra_headers.items():
                self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":  # по RFC HEAD не должен содержать тело
            self.wfile.write(body)

    def _reject(self) -> None:
        """404 для чужих путей, 405 для неподдерживаемого метода на /handle."""
        path = _request_path(self.path)
        if path == "/handle":
            self._send_json(
                405,
                {"error": "Метод не поддерживается", "method": self.command},
                extra_headers={"Allow": "POST"},
            )
        else:
            self._send_json(404, {"error": "Ресурс не найден", "path": path})

    def _drain_body(self) -> bool:
        """Считывает тело запроса по Content-Length, ничего не сохраняя.

        Тело отбрасывается целиком (JSON не разбирается), чтобы не закрывать
        соединение с непрочитанными данными: иначе ядро шлёт TCP RST, который
        может убить уже отправленный ответ и заставить прокси удалить
        исправный бэкенд. Тело больше 1 МиБ не читается: отправляется 413,
        соединение закрывается, возвращается False. Возвращает True, если
        отвечать PONG можно.
        """
        raw_length = self.headers.get("Content-Length")
        if raw_length is None:
            return True  # тела нет — читать нечего
        try:
            length = int(raw_length)
        except ValueError:
            return True  # заголовок нечитаем — отбрасывать нечего
        if length <= 0:
            return True
        if length > MAX_DRAIN_BYTES:
            self._send_json(
                413,
                {
                    "error": (
                        f"Тело запроса слишком велико (максимум {MAX_DRAIN_BYTES} байт)"
                    )
                },
                extra_headers={"Connection": "close"},
            )
            self.close_connection = True
            return False
        remaining = length
        while remaining > 0:
            chunk = self.rfile.read(min(remaining, 64 * 1024))
            if not chunk:
                break  # соединение оборвано — дальше нечего читать
            remaining -= len(chunk)
        return True

    def do_POST(self) -> None:
        """POST /handle -> 200 {"message": "PONG", "backend_id": "<id>"}."""
        path = _request_path(self.path)
        if path != "/handle":
            self._send_json(404, {"error": "Ресурс не найден", "path": path})
            return
        if not self._drain_body():
            return  # ответ 413 уже отправлен, соединение закрывается
        backend_id = getattr(self.server, "backend_id", "")
        self._send_json(200, {"message": "PONG", "backend_id": backend_id})

    def do_GET(self) -> None:
        self._reject()

    def do_HEAD(self) -> None:
        self._reject()

    def do_PUT(self) -> None:
        self._reject()

    def do_DELETE(self) -> None:
        self._reject()

    def do_PATCH(self) -> None:
        self._reject()

    def do_OPTIONS(self) -> None:
        self._reject()


def _handle_stop_signal(signum: int, frame) -> None:
    """Обработчик SIGINT/SIGTERM: только поднимает флаг остановки.

    Ничего не блокирует и не вызывает server.shutdown() — это исключает
    взаимоблокировку с циклом обслуживания.
    """
    stop_event.set()


def main() -> int:
    server_id = uuid.uuid4().hex  # уникальный идентификатор этого бэкенда
    port = read_port()
    proxy_url = read_proxy_url()

    # 1) Сначала занимаем порт — только после этого регистрируемся.
    try:
        httpd = ThreadingHTTPServer(("0.0.0.0", port), BackendHandler)
    except OSError as exc:
        print(
            f"Не удалось занять порт {port} на адресе 0.0.0.0: {exc}", file=sys.stderr
        )
        return 1
    # Потоки-обработчики — демонами, чтобы SIGTERM не зависал на них.
    httpd.daemon_threads = True
    httpd.backend_id = server_id

    # URL, который сообщаем прокси (хост берётся из BACKEND_HOST).
    backend_url = f"http://{os.environ.get('BACKEND_HOST', '127.0.0.1')}:{port}"

    registered = False  # подтверждена ли регистрация в прокси
    serving = False  # запущен ли цикл serve_forever
    worker: Optional[threading.Thread] = None
    try:
        # Обработчики сигналов ставим заранее: сигнал во время регистрации
        # или обслуживания лишь поднимет флаг stop_event.
        signal.signal(signal.SIGINT, _handle_stop_signal)
        signal.signal(signal.SIGTERM, _handle_stop_signal)

        # 2) Регистрация в прокси: POST /register, таймаут 5 с.
        register_url = f"{proxy_url}/register"
        try:
            status, body = post_json(
                register_url,
                {"id": server_id, "url": backend_url},
                timeout=5.0,
            )
        except (error.URLError, OSError) as exc:
            print(f"Регистрация не удалась: {describe_error(exc)}")
            return 1
        if not 200 <= status < 300:
            print(f"Регистрация не удалась: HTTP {status}: {body}")
            return 1
        registered = True
        print(f"Регистрация прошла успешно. id сервера: {server_id}", flush=True)

        # 3) Цикл обслуживания — в потоке-демоне; основной поток ждёт
        # сигнала остановки и затем сам вызывает server.shutdown().
        worker = threading.Thread(
            target=httpd.serve_forever,
            name="backend-serve",
            daemon=True,
        )
        worker.start()
        serving = True
        while not stop_event.wait(timeout=0.5):
            if not worker.is_alive():  # цикл неожиданно завершился
                break
    except KeyboardInterrupt:
        # Ctrl+C до установки обработчиков сигналов (фаза ввода/старта).
        print("\nПолучен сигнал остановки, завершаю работу...")
    finally:
        # 4) Остановка сервера, закрытие сокета и отключение от прокси.
        if serving:
            httpd.shutdown()  # из основного потока, не из обработчика
            worker.join(timeout=5)
        httpd.server_close()
        if registered:
            unregister_from_proxy(proxy_url, server_id)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        # Последний рубеж: прерывание на этапе ввода, без трассировки.
        print("\nОперация прервана пользователем.")
        sys.exit(0)
