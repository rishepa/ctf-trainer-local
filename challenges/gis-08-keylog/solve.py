#!/usr/bin/env python3
"""Keylog — восстановление ввода с клавиатуры из USB-дампа keeb.pcap.

Запуск (нужен tshark):
    python3 solve.py [path/to/keeb.pcap]

Разбор: интерфейс 1.3.1 шлёт 9-байтовые HID-репорты
    [report_id=01][modifier][reserved][key0..key5]
Кодировка — таблица HID Usage ID (boot keyboard), с учётом модификатора
Shift (0x02 / 0x20).
"""
import re
import subprocess
import sys
from pathlib import Path

PCAP = sys.argv[1] if len(sys.argv) > 1 else str(
    Path(__file__).resolve().parent / "files" / "keeb.pcap")

# HID Usage ID (boot keyboard) -> (без Shift, с Shift)
USAGES = {
    0x04: ("a", "A"), 0x05: ("b", "B"), 0x06: ("c", "C"), 0x07: ("d", "D"),
    0x08: ("e", "E"), 0x09: ("f", "F"), 0x0a: ("g", "G"), 0x0b: ("h", "H"),
    0x0c: ("i", "I"), 0x0d: ("j", "J"), 0x0e: ("k", "K"), 0x0f: ("l", "L"),
    0x10: ("m", "M"), 0x11: ("n", "N"), 0x12: ("o", "O"), 0x13: ("p", "P"),
    0x14: ("q", "Q"), 0x15: ("r", "R"), 0x16: ("s", "S"), 0x17: ("t", "T"),
    0x18: ("u", "U"), 0x19: ("v", "V"), 0x1a: ("w", "W"), 0x1b: ("x", "X"),
    0x1c: ("y", "Y"), 0x1d: ("z", "Z"),
    0x1e: ("1", "!"), 0x1f: ("2", "@"), 0x20: ("3", "#"), 0x21: ("4", "$"),
    0x22: ("5", "%"), 0x23: ("6", "^"), 0x24: ("7", "&"), 0x25: ("8", "*"),
    0x26: ("9", "("), 0x27: ("0", ")"),
    0x28: ("<ENTER>", "<ENTER>"), 0x29: ("<ESC>", "<ESC>"),
    0x2a: ("<BKSP>", "<BKSP>"), 0x2b: ("<TAB>", "<TAB>"),
    0x2c: (" ", " "), 0x2d: ("-", "_"), 0x2e: ("=", "+"),
    0x2f: ("[", "{"), 0x30: ("]", "}"), 0x31: ("\\", "|"),
    0x33: (";", ":"), 0x34: ("'", '"'), 0x35: ("`", "~"),
    0x36: (",", "<"), 0x37: (".", ">"), 0x38: ("/", "?"),
}
SHIFT = 0x02

# 1) вытащить сырые HID-репорты интерфейса клавиатуры
out = subprocess.run(
    ["tshark", "-r", PCAP, "-T", "fields",
     "-e", "frame.number", "-e", "usb.src", "-e", "usb.capdata"],
    capture_output=True, text=True, check=True).stdout

reports = []
for line in out.splitlines():
    cols = line.split("\t")
    if len(cols) < 3 or cols[1] != "1.3.1" or not cols[2]:
        continue
    raw = bytes.fromhex(cols[2])
    if len(raw) != 9:
        continue
    reports.append(raw)

print(f"[*] HID-репортов интерфейса 1.3.1: {len(reports)}")

# 2) каждый репорт с ненулевым key — это нажатие (release идёт отдельным нулём)
events, buf, line_no = [], "", 0
for rep in reports:
    mod, key = rep[1], rep[3]
    if key == 0:
        continue
    if key == 0x2a:            # Backspace — правим локальный буфер строки
        buf = buf[:-1]
    elif key == 0x28:           # Enter — строка завершена
        events.append(("line", line_no, buf))
        line_no += 1
        buf = ""
        continue
    else:
        pair = USAGES.get(key)
        if pair is None:
            ch = f"<0x{key:02x}>"
        else:
            ch = pair[1] if (mod & SHIFT) else pair[0]
        buf += ch
if buf:
    events.append(("line", line_no, buf))

print("\n== сырая последовательность нажатий (с учётом backspace) ==")
for _, _, text in events:
    print(f"  {text}")

# 3) отдельно покажем «сырой» поток, где backspace — просто символ
print("\n== поток кодов (raw) ==")
raw_stream = ""
for rep in reports:
    mod, key = rep[1], rep[3]
    if key == 0:
        continue
    if key == 0x2a:
        raw_stream += "<BKSP>"
    elif key == 0x28:
        raw_stream += "<ENTER>\n"
    else:
        pair = USAGES.get(key)
        raw_stream += (pair[1] if mod & SHIFT else pair[0]) if pair else f"<0x{key:02x}>"
print(raw_stream)

# 4) итоговый пароль — последняя строка ПОСЛЕ обработки backspace
print("\n== итог ==")
if events:
    print(f"  последняя введённая строка: {events[-1][2]}")

m = re.search(r"GIS\{[^}\n]*\}", "\n".join(t for _, _, t in events))
print(f"  флаг: {m.group(0) if m else 'НЕ НАЙДЕН'}")
print(f"\n[+] {m.group(0) if m else 'флаг не найден'}")
