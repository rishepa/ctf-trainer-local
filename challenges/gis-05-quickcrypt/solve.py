#!/usr/bin/env python3
"""QuickCrypt — восстановление onboarding-токена (офлайн).

Атака Хастада (broadcast attack): одинаковый m, e=3, три взаимно простых
модуля. Решаем CRT по получателям 1..3 и извлекаем точный кубический корень.
4-й получатель — «приманка» (другой m), комбинации с ним не работают.

Запуск:  python3 solve.py
Зависимости: gmpy2
"""
import re
from pathlib import Path

import gmpy2

PARAMS = Path(__file__).parent / 'files' / 'params.txt'


def load_params(text: str) -> dict:
    out = {}
    for key, val in re.findall(r'^\s*(\w+)\s*=\s*(\S+)\s*$', text, re.M):
        out[key] = int(val)
    return out


def crt(residues: list[int], moduli: list[int]) -> int:
    big_n = 1
    for n in moduli:
        big_n *= n
    x = 0
    for r, n in zip(residues, moduli):
        ni = big_n // n
        x += r * ni * int(gmpy2.invert(ni, n))
    return x % big_n


def main() -> None:
    p = load_params(PARAMS.read_text())
    e = p['e']
    assert e == 3
    ns = [p['n1'], p['n2'], p['n3'], p['n4']]
    cs = [p['c1'], p['c2'], p['c3'], p['c4']]

    # Получатели 1..3 несут одинаковый токен; 4-й — приманка с другим m.
    m3 = crt(cs[:3], ns[:3])
    m, exact = gmpy2.iroot(m3, 3)
    assert exact, 'кубический корень не точный — проверьте набор получателей'

    token = int(m).to_bytes((int(m).bit_length() + 7) // 8, 'big')
    print('m (первые 3) =', int(m))
    print('exact        =', exact)
    print('token        =', token.decode())

    # Контроль: шифртексты 1..3 действительно восстанавливаются из m
    for i in range(3):
        assert pow(int(m), e, ns[i]) == cs[i], i
    print('проверка pow(m,3,n_i)==c_i для i=1..3: OK')

    # Для 4-го получателя кубический корень не точный (приманка)
    m4 = crt(cs[1:4], ns[1:4])
    _, exact4 = gmpy2.iroot(m4, 3)
    print('набор {2,3,4} даёт точный корень:', exact4)


if __name__ == '__main__':
    main()
