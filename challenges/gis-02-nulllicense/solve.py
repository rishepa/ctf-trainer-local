#!/usr/bin/env python3
"""NullLicense — восстановление лицензионного ключа (офлайн).

В files/nulllicense лежит stripped ELF с самодельной байткод-VM:
  * интерпретатор       — 0x1228
  * байткод (65 байт)   — 0x2020
  * память VM (34 байта) — 0x2080
Для c = 0..31 проверка делает:
    x = prev ^ input[c]
    y = rol(x,3) ^ 0x5b          при нечётном c
    y = (x + 0x27) ^ 0x9d        при чётном c
    y == data[c+2],  prev = input[c],  prev стартует с data[1] = 0x3c

Скрипт читает таблицу data прямо из файла, обращает алгоритм и прогоняет
полученный ключ через настоящий бинарник.

Запуск:  python3 solve.py
"""
import subprocess
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parent
BIN = BASE / 'files' / 'nulllicense'

DATA_OFF = 0x2080
DATA_LEN = 34


def ror(x: int, n: int) -> int:
    return ((x >> n) | (x << (8 - n))) & 0xFF


def rol(x: int, n: int) -> int:
    return ((x << n) | (x >> (8 - n))) & 0xFF


def load_data() -> list[int]:
    raw = BIN.read_bytes()
    data = list(raw[DATA_OFF:DATA_OFF + DATA_LEN])
    if len(data) != DATA_LEN:
        raise SystemExit('не удалось прочитать таблицу VM из бинарника')
    # sanity: первый байт 0x00, стартовый prev — data[1]
    if data[0] != 0x00 or data[1] != 0x3C:
        raise SystemExit('таблица VM не совпала с ожидаемой раскладкой')
    return data


def recover_key(data: list[int]) -> bytes:
    prev = data[1]  # 0x3c
    key = bytearray()
    for c in range(32):
        e = data[c + 2]
        if c % 2 == 0:
            x = ((e ^ 0x9D) - 0x27) & 0xFF
        else:
            x = ror(e ^ 0x5B, 3)
        ch = x ^ prev
        key.append(ch)
        prev = ch
    return bytes(key)


def forward_ok(key: bytes, data: list[int]) -> bool:
    """Прямой прогон восстановленного алгоритма — контроль."""
    prev = data[1]
    for c in range(32):
        x = prev ^ key[c]
        y = (rol(x, 3) ^ 0x5B) if c & 1 else ((x + 0x27) ^ 0x9D)
        if (y & 0xFF) != data[c + 2]:
            return False
        prev = key[c]
    return True


def main() -> None:
    data = load_data()
    key = recover_key(data)
    print('data[2:34] =', ' '.join(f'{b:02x}' for b in data[2:]))
    print('key        =', key.decode('utf-8', errors='replace'))
    print('len        =', len(key))
    print('forward    =', forward_ok(key, data))

    proc = subprocess.run(
        [str(BIN)],
        input=key + b'\n',
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        timeout=20,
        cwd=str(BASE),
    )
    out = proc.stdout.decode('utf-8', errors='replace')
    print('--- вывод files/nulllicense ---')
    print(out.rstrip())
    print('--- конец вывода ---')
    accepted = 'License accepted' in out
    print('binary accepted =', accepted)
    if not accepted:
        sys.exit(1)


if __name__ == '__main__':
    main()
