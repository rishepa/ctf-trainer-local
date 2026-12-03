#!/usr/bin/env python3
"""EgressWatch — восстановление эксфильтрованных данных из журнала исходящих соединений.

Логика:
  1. Найти аномального получателя (по числу сессий / URI с параметром e=).
  2. Отфильтровать сессии на этот хост, отсортировать по epoch.
  3. Склеить фрагменты параметра `e` и base64-декодировать.
"""
import base64
import json
import re
import sys
from collections import Counter
from pathlib import Path
from urllib.parse import parse_qs, urlparse

DEFAULT = Path(__file__).resolve().parent / "files" / "egresswatch_export.json"
PATH = Path(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT

data = json.load(open(PATH))
sessions = data["sessions"]

print(f"[*] сессий: {len(sessions)}, всего записей: {data.get('total')}")

# --- 1. разведка: кто наиболее подозрителен -------------------------------
by_host = Counter(s["dst_host"] for s in sessions)
by_verdict = Counter(s["verdict"] for s in sessions)
print("[*] verdict:", dict(by_verdict))

# кандидаты: hosts, у которых часть URI содержит параметр e= (баз64-фрагменты)
cand = Counter()
for s in sessions:
    q = parse_qs(urlparse(s["uri"]).query)
    if re.fullmatch(r"[A-Za-z0-9+/=]{1,16}", q.get("e", [""])[0]) and q.get("e"):
        cand[s["dst_host"]] += 1
print("[*] хосты с параметром e=:", dict(cand))

# фиксируем аномального получателя
DST = cand.most_common(1)[0][0]
print(f"[*] подозрительный хост: {DST}  (всего сессий на него: {by_host[DST]})")

# --- 2. сбор фрагментов ----------------------------------------------------
parts = []
for s in sessions:
    if s["dst_host"] != DST:
        continue
    q = parse_qs(urlparse(s["uri"]).query)
    frag = q.get("e", [None])[0]
    if frag is None:
        continue
    parts.append((s["epoch"], s["id"], frag, s["src_host"]))

parts.sort()
print(f"[*] фрагментов: {len(parts)}  src: {set(p[3] for p in parts)}")
for e, i, f, _ in parts:
    print(f"    epoch={e} id={i:>3} e={f}")

blob = "".join(p[2] for p in parts)
print(f"[*] склейка: {blob}")

# --- 3. base64-декодирование ---------------------------------------------
blob += "=" * (-len(blob) % 4)
flag = base64.b64decode(blob).decode()
print(f"[+] {flag}")
