#!/usr/bin/env python3
"""GeoToolkit Pro — восстановление лицензионного ключа (офлайн).

Алгоритм восстановлен из main.pyc (PyInstaller onefile -> pyinstxtractor-ng ->
xdis-disassembly):
    _SEED=155, _A=77, _C=47, _CHK=54, _LEN=30,
    _BLOB='iWwDRFBasnzajh8Y8oEe9PWG2SjBl0tG6A38NDE8'
    keystream: s = (s*_A + _C) & 255, старт s = _SEED
    ключ = base64(_BLOB) XOR keystream

Скрипт не только считает ключ, но и прогоняет его через настоящий бинарник
из files/ (PyInstaller onefile), проверяя строку "License valid".

Запуск:  python3 solve.py
"""
import base64
import subprocess
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parent
BIN = BASE / 'files' / 'geotoolkit-pro'

_SEED = 155
_A = 77
_C = 47
_CHK = 54
_LEN = 30
_BLOB = 'iWwDRFBasnzajh8Y8oEe9PWG2SjBl0tG6A38NDE8'


def keystream(n: int) -> bytes:
    s = _SEED
    out = bytearray()
    for _ in range(n):
        s = (s * _A + _C) & 255
        out.append(s)
    return bytes(out)


def unlock() -> str:
    raw = base64.b64decode(_BLOB)
    ks = keystream(len(raw))
    return bytes(a ^ b for a, b in zip(raw, ks)).decode('utf-8')


def verify(candidate: str) -> bool:
    """Точная копия verify() из main.pyc."""
    if len(candidate) != _LEN:
        return False
    if (sum(candidate.encode('utf-8')) & 255) != _CHK:
        return False
    return candidate == unlock()


def run_binary(key: str) -> bool:
    """Скармливаем ключ настоящему trial-бинарнику из files/."""
    if not BIN.is_file():
        print(f'[!] нет бинарника {BIN}, пропускаю проверку')
        return False
    proc = subprocess.run(
        [str(BIN)],
        input=(key + '\n').encode(),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        timeout=60,
        cwd=str(BASE),
    )
    out = proc.stdout.decode('utf-8', errors='replace')
    print('--- вывод files/geotoolkit-pro ---')
    print(out.rstrip())
    print('--- конец вывода ---')
    return 'License valid' in out


def main() -> None:
    key = unlock()
    print('key    =', key)
    print('len    =', len(key), '(требуется', _LEN, ')')
    print('chk    =', sum(key.encode()) & 255, '(требуется', _CHK, ')')
    print('verify =', verify(key))

    accepted = run_binary(key)
    print('binary accepted =', accepted)
    if not (verify(key) and accepted):
        sys.exit(1)


if __name__ == '__main__':
    main()
