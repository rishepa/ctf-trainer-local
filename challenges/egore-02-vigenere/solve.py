#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Решение задания «Три ключа»: Виженер с известной длиной ключа."""
from __future__ import annotations

import collections
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
ABC = "АБВГДЕЁЖЗИЙКЛМНОПРСТУФХЦЧШЩЪЫЬЭЮЯ"
FREQ = {
    "О": 0.090, "Е": 0.072, "А": 0.062, "И": 0.062, "Н": 0.053,
    "Т": 0.053, "С": 0.045, "Р": 0.040, "В": 0.038, "Л": 0.035,
    "К": 0.028, "М": 0.026, "Д": 0.025, "П": 0.023, "У": 0.021,
    "Я": 0.018, "Ы": 0.016, "З": 0.016, "Ь": 0.014, "Ъ": 0.014,
    "Б": 0.014, "Г": 0.013, "Ч": 0.012, "Й": 0.010, "Х": 0.009,
    "Ж": 0.007, "Ю": 0.006, "Ш": 0.006, "Ц": 0.004, "Щ": 0.003,
    "Э": 0.003, "Ф": 0.002,
}
KEY_LEN = 6


def chi2(values: list[int]) -> float:
    n = len(values)
    counts = collections.Counter(values)
    return sum(
        (counts.get(j, 0) - FREQ.get(ABC[j], 0.0) * n) ** 2
        / (FREQ.get(ABC[j], 0.0) * n + 1e-9)
        for j in range(len(ABC))
    )


def main() -> None:
    text = (HERE / "files" / "cipher.txt").read_text(encoding="utf-8")
    chars = [(i, ABC.index(c)) for i, c in enumerate(text) if c in ABC]

    shifts: list[int] = []
    for pos in range(KEY_LEN):
        column = [v for k, (_, v) in enumerate(chars) if k % KEY_LEN == pos]
        shifts.append(
            min(
                range(len(ABC)),
                key=lambda s: chi2([(v - s) % len(ABC) for v in column]),
            )
        )

    print("Длина ключа:", KEY_LEN)
    print("Сдвиги по позициям:", shifts)
    print("Ключ:", "".join(ABC[s] for s in shifts))
    print()

    out = list(text)
    for k, (i, v) in enumerate(chars):
        out[i] = ABC[(v - shifts[k % KEY_LEN]) % len(ABC)]
    plain = "".join(out)
    print("Открытый текст:")
    print(plain)
    print()

    match = re.search(r"ПАРОЛЬ К ФИНАЛЬНОМУ ЗАДАНИЮ:\s*([^.]+)\.", plain)
    if not match:
        raise SystemExit("не удалось вытащить пароль из открытого текста")
    flag = "CTF{" + match.group(1).strip().lower().replace(" ", "_") + "}"
    print("Флаг:", flag)


if __name__ == "__main__":
    main()
