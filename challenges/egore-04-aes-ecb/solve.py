#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Решение задания «Близнецы»: ищем повторяющийся блок AES-ECB."""
from __future__ import annotations

from pathlib import Path

HERE = Path(__file__).resolve().parent

lines = [
    line.strip()
    for line in (HERE / "files" / "blocks.txt").read_text(encoding="utf-8").splitlines()
    if line.strip() and not line.startswith("#")
]

for number, line in enumerate(lines, 1):
    blocks = [line[i:i + 32] for i in range(0, len(line), 32)]
    if len(set(blocks)) < len(blocks):
        duplicate = [b for b in blocks if blocks.count(b) > 1][0]
        print(f"Строка {number}: блоки")
        for i, block in enumerate(blocks, 1):
            mark = "  <-- повтор" if block == duplicate else ""
            print(f"   блок {i}: {block}{mark}")
        print()
        print(f"Флаг: CTF{{{number}_{duplicate}}}")
        break
else:
    raise SystemExit("повторяющихся блоков не найдено")
