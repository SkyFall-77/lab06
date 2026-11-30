#!/usr/bin/env python3
"""Генерирует локальный секрет, не выводя значение и не заменяя существующее."""
from pathlib import Path
import os
import secrets

root = Path(__file__).resolve().parents[1]
directory = root / "secrets"
directory.mkdir(mode=0o700, exist_ok=True)
directory.chmod(0o700)
target = directory / "db_password.txt"
try:
    descriptor = os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o444)
except FileExistsError:
    print("Секрет уже существует; значение сохранено.")
else:
    with os.fdopen(descriptor, "w") as stream:
        stream.write(secrets.token_urlsafe(32) + "\n")
    # Файл читают postgres и Docker; доступ на хосте ограничивает каталог 0700.
    target.chmod(0o444)
    print("Секрет создан; содержимое не выводится.")
