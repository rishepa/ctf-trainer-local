#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Решение задания «Ведомость, которую лучше не видеть».

Идея: p и q выбраны слишком близкими, поэтому n раскладывается методом Ферма.
"""
from __future__ import annotations

import json
from math import isqrt
from pathlib import Path

HERE = Path(__file__).resolve().parent
TASK = HERE / "files" / "task.json"
ENC = HERE / "files" / "vedomost.enc"


def fermat(n: int, limit: int = 10**7) -> tuple[int, int, int]:
    """Возвращает (p, q, число итераций) для n = p*q при близких p и q."""
    a = isqrt(n)
    if a * a < n:
        a += 1  # a = ceil(sqrt(n))
    for step in range(limit):
        b2 = a * a - n
        b = isqrt(b2)
        if b * b == b2:  # b2 — полный квадрат
            return a - b, a + b, step
        a += 1
    raise RuntimeError(f"не удалось разложить за {limit} итераций")


def main() -> None:
    task = json.loads(TASK.read_text(encoding="utf-8"))
    n = int(task["n"], 16)
    e = task["e"]
    c = int(ENC.read_text(encoding="utf-8").strip(), 16)

    p, q, steps = fermat(n)
    assert p * q == n, "разложение неверно"
    assert p != q

    phi = (p - 1) * (q - 1)
    d = pow(e, -1, phi)
    m = pow(c, d, n)
    msg = m.to_bytes((m.bit_length() + 7) // 8, "big").decode()

    print("итераций Ферма :", steps)
    print("p              :", format(p, "x"))
    print("q              :", format(q, "x"))
    print("q - p          :", q - p)
    print("d              :", format(d, "x"))
    print("m (hex)        :", format(m, "x"))
    print("сообщение      :", msg)

    # Самопроверка: шифруем обратно открытым ключом.
    assert pow(m, e, n) == c, "проверка шифрования не прошла"
    print("проверка       : OK (pow(m, e, n) == c)")
    print("Флаг           :", msg)


if __name__ == "__main__":
    main()
