#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Клиент прокси-сервера задачи FinTech (только стандартная библиотека, 3.9+).

Считывает URL прокси, отправляет POST /handle с {"message": "PING"}
(таймаут 60 с), печатает ответ и завершается с кодом 0/1.
Ошибки печатаются как понятные русские сообщения — трассировок нет.
"""

import json
import socket
import sys
from urllib import error, request

# Таймаут запроса к прокси, секунд. Прокси может последовательно перебирать
# до 10 зависших бэкендов по PROXY_BACKEND_TIMEOUT каждый, поэтому клиент
# ждёт дольше, чем один таймаут бэкенда, чтобы не сорвать ответ.
CLIENT_TIMEOUT = 60


def read_proxy_url() -> str:
    """Считывает URL прокси и снимает завершающие '/'."""
    try:
        raw = input("URL прокси-сервера: ").strip().rstrip("/")
    except EOFError:
        print("URL прокси-сервера не введён.", file=sys.stderr)
        sys.exit(1)
    return raw


def describe_failure(url: str, exc: BaseException) -> str:
    """Описание причины сбоя: отказ соединения, таймаут, DNS, кривой URL."""
    reason = exc.reason if isinstance(exc, error.URLError) else exc
    text = str(reason).strip()
    if isinstance(reason, ValueError):
        cause = f"некорректный URL ({text})" if text else "некорректный URL"
    elif isinstance(reason, (socket.timeout, TimeoutError)):
        cause = "превышено время ожидания (timeout)"
    elif isinstance(reason, ConnectionRefusedError):
        cause = (
            f"соединение отклонено (connection refused): {text}"
            if text
            else "соединение отклонено (connection refused)"
        )
    elif isinstance(reason, socket.gaierror):
        cause = f"ошибка DNS ({text})" if text else "ошибка DNS"
    elif isinstance(reason, OSError):
        cause = f"сетевая ошибка ({text})" if text else "сетевая ошибка"
    else:
        cause = text or exc.__class__.__name__
    return f"Не удалось подключиться к прокси {url}: {cause}"


def pretty_json(raw: str) -> str:
    """Форматирует JSON с отступами; если это не JSON — возвращает как есть."""
    try:
        parsed = json.loads(raw)
    except ValueError:
        return raw
    return json.dumps(parsed, ensure_ascii=False, indent=2)


def main() -> int:
    proxy_url = read_proxy_url()
    handle_url = f"{proxy_url}/handle"
    payload = json.dumps({"message": "PING"}).encode("utf-8")
    req = request.Request(
        handle_url,
        data=payload,
        method="POST",
        headers={"Content-Type": "application/json"},
    )
    try:
        with request.urlopen(req, timeout=CLIENT_TIMEOUT) as resp:
            status = resp.status
            body = resp.read().decode("utf-8", "replace")
    except error.HTTPError as exc:
        # Прокси ответил, но статус не 2xx.
        body = exc.read().decode("utf-8", "replace")
        print(f"Ошибка прокси: HTTP {exc.code}: {body}")
        return 1
    except (error.URLError, OSError, ValueError) as exc:
        # Соединение не установлено: отказ, таймаут, DNS, кривой URL.
        print(describe_failure(handle_url, exc))
        return 1

    if 200 <= status < 300:
        print(pretty_json(body))
        return 0
    print(f"Ошибка прокси: HTTP {status}: {body}")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\nОперация прервана пользователем.", file=sys.stderr)
        sys.exit(1)
