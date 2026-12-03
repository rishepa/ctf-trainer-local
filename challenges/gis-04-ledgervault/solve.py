#!/usr/bin/env python3
"""LedgerVault — расшифровка vault (офлайн).

Модуль n построен «быстрой» парой почти равных простых (см. keygen.py:
_fast_prime_pair), поэтому годится факторизация Ферма.
Запуск:  python3 solve.py
Зависимости: gmpy2, pycryptodome
"""
import re
from pathlib import Path

import gmpy2
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad

PARAMS = Path(__file__).parent / 'files' / 'params.txt'


def load_ints(text: str) -> dict:
    out = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith('#') or '=' not in line:
            continue
        key, _, val = line.partition('=')
        key, val = key.strip(), val.strip()
        if re.fullmatch(r'[0-9]+', val):
            out[key] = int(val)
        else:
            out[key] = val
    return out


def fermat_factor(n: int) -> tuple[int, int]:
    a = int(gmpy2.isqrt(n)) + 1
    if a * a < n:
        a += 1
    while True:
        b2 = a * a - n
        b = gmpy2.isqrt(b2)
        if b * b == b2:
            return int(a - b), int(a + b)
        a += 1


def main() -> None:
    prm = load_ints(PARAMS.read_text())
    e, n, c = prm['e'], prm['n'], prm['c']
    blob = bytes.fromhex(prm['blob'])

    p, q = fermat_factor(n)
    assert p * q == n
    d = int(gmpy2.invert(e, (p - 1) * (q - 1)))
    m = pow(c, d, n)
    raw = m.to_bytes((m.bit_length() + 7) // 8, 'big')
    assert len(raw) == 48, f'ожидалось 48 байт (iv||key), получено {len(raw)}'
    iv, key = raw[:16], raw[16:]

    secret = unpad(AES.new(key, AES.MODE_CBC, iv).decrypt(blob), 16)
    print('|p-q|  =', abs(p - q), '(мало для 512-битных простых -> Ферма сходится быстро)')
    print('secret =', secret.decode())


if __name__ == '__main__':
    main()
