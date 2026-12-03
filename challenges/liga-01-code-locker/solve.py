#!/usr/bin/env python3
"""Кодовый замок (CTF Liga, reverse 864) — проверка найденного маршрута.

Маршрут восстановлен реверсом VM внутри locker.exe (55x55 узлов, проверка
CRC-32 / XOR-условий / двух 64-битных сумм). Здесь скрипт подаёт его в stdin
Windows-приложения через wine и вытаскивает настоящую «квитанцию» — флаг.

Заодно показывает, что строка `Opened.` — приманка: она печатается и при
неверном маршруте.

Запуск:  python3 solve.py [--no-decoy]
"""

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parent
EXE = BASE / "files" / "locker.exe"

# 55 символов, регистрозависимы
ROUTE = b"RQaC8hcgWjICQdqUGb2aV6c2Tr68AcUkdBqbdbgos8UkIS2FXhDQZLH"

# Для проверки приманки: любой неверный ввод.
WRONG = b"flag{test}"


def run_locker(data: bytes) -> str:
    env = os.environ.copy()
    env["WINEDEBUG"] = "-all"  # не засорять вывод отладкой wine
    p = subprocess.run(
        ["wine", str(EXE)],
        input=data + b"\n",
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env=env,
        timeout=120,
    )
    return p.stdout.decode("latin1", "replace")


def main() -> None:
    if not EXE.exists():
        sys.exit(f"[!] нет файла: {EXE}")
    if not shutil.which("wine"):
        sys.exit("[!] нужен wine (пакет wine / wine64)")

    if len(ROUTE) != 55:
        sys.exit(f"[!] длина маршрута {len(ROUTE)}, а нужна 55")

    print(f"[+] маршрут ({len(ROUTE)} символов): {ROUTE.decode()}")

    if "--no-decoy" not in sys.argv:
        wrong_out = run_locker(WRONG)
        print("[i] вывод при неверном маршруте:")
        for line in wrong_out.splitlines():
            if line.strip():
                print(f"    {line}")
        if "Opened." in wrong_out:
            print("[i] `Opened.` действительно печатается и при неверном вводе — это приманка.")
        if re.search(r"flag\{", wrong_out):
            print("[!] неверный маршрут внезапно дал флаг — проверь бинарник", file=sys.stderr)
            sys.exit(1)

    out = run_locker(ROUTE)
    print("[i] вывод при верном маршруте:")
    for line in out.splitlines():
        if line.strip():
            print(f"    {line}")

    m = re.search(r"flag\{[^}]+\}", out)
    if not m:
        sys.exit("[!] флаг не найден — маршрут или бинарник не тот")
    print(f"[+] ФЛАГ: {m.group(0)}")


if __name__ == "__main__":
    main()
