#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Решение задания «Смена караула»: подбор сдвига Цезаря по хи-квадрат."""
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


def shift_text(text: str, shift: int) -> str:
    return "".join(
        ABC[(ABC.index(c) + shift) % len(ABC)] if c in ABC else c for c in text
    )


def chi2(text: str) -> float:
    letters = [c for c in text if c in ABC]
    n = len(letters)
    counts = collections.Counter(letters)
    return sum(
        (counts.get(c, 0) - FREQ.get(c, 0.0) * n) ** 2
        / (FREQ.get(c, 0.0) * n + 1e-9)
        for c in ABC
    )


def main() -> None:
    text = (HERE / "files" / "cipher.txt").read_text(encoding="utf-8")
    scores = sorted((chi2(shift_text(text, s)), s) for s in range(len(ABC)))
    best = scores[0][1]
    print("Лучшие сдвиги (хи-квадрат, сдвиг расшифровки):")
    for value, shift in scores[:5]:
        print(f"   {value:8.2f}  сдвиг {shift:2d}")
    print()
    print("Сдвиг РАСШИФРОВКИ:", best)
    print("Сдвиг ШИФРОВАНИЯ: ", (len(ABC) - best) % len(ABC))
    print()

    plain = shift_text(text, best)
    print("Открытый текст:")
    print(plain)
    print()

    match = re.search(
        r"ПАРОЛЬ К СЛЕДУЮЩЕМУ ИСПЫТАНИЮ ЗВУЧИТ ТАК:\s*([^.]+)\.", plain
    )
    if not match:
        raise SystemExit("не удалось вытащить пароль из открытого текста")
    flag = "CTF{" + match.group(1).strip().lower().replace(" ", "_") + "}"
    print("Флаг:", flag)


if __name__ == "__main__":
    main()
