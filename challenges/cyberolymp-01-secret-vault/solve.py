#!/usr/bin/env python3
"""Secret Vault (CyberOlymp, reverse 500) — решатель.

Два независимых пути:
  1) статически: encrypted_flag из .data XOR 0x42;
  2) динамически: отправить пароль бинарнику и распарсить вывод.

Запуск:  python3 solve.py
"""

import re
import subprocess
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parent
VAULT = BASE / "files" / "vault"

PASSWORD = b"h4ck3r_2026_ctf"

# encrypted_flag из .data (0x4040), 25 байт
ENC = bytes.fromhex(
    "24 2e 23 25 39 3a 72 30 1d 73 31 1d "
    "24 37 2c 1d 24 72 30 1d 29 73 26 31 3f"
)


def static_flag() -> str:
    # В бинарнике и первые 16 байт, и хвост XOR-ятся с 0x42.
    return bytes(b ^ 0x42 for b in ENC).decode()


def run_binary() -> str | None:
    if not VAULT.exists():
        return None
    try:
        p = subprocess.run(
            [str(VAULT)],
            input=PASSWORD + b"\n",
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        print(f"[!] не удалось запустить {VAULT}: {exc}", file=sys.stderr)
        return None
    m = re.search(rb"flag\{[^}]+\}", p.stdout)
    return m.group(0).decode() if m else None


def main() -> None:
    flag = static_flag()
    print(f"[+] Пароль: {PASSWORD.decode()}")
    print(f"[+] Статическая расшифровка: {flag}")

    dynamic = run_binary()
    if dynamic:
        print(f"[+] Бинарник с этим паролем печатает: {dynamic}")
        if dynamic != flag:
            print("[!] статический и динамический результаты не совпали", file=sys.stderr)
            sys.exit(1)
    else:
        print("[i] динамическую проверку пропустили (нет бинарника/не запускается)")

    if flag != "flag{x0r_1s_fun_f0r_k1ds}":
        print("[!] неожиданный флаг", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
