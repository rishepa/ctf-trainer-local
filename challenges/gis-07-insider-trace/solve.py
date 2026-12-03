#!/usr/bin/env python3
"""Insider Trace — восстановление утечки по артефактам профиля Chrome.

Путь 1: SQL по files/History (downloads + urls + visits) — что, откуда и куда.
Путь 2: XOR пары base64url-строк из files/Bookmarks (токен `d=` из History XOR
        ключ `#k=` из закладки backup) — получаем сообщение (флаг).
"""
import base64
import json
import re
import sqlite3
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parent
FILES = BASE / "files"

# ---------- путь 1: SQL по History -----------------------------------------
con = sqlite3.connect(f"file:{FILES / 'History'}?mode=ro", uri=True)
con.row_factory = sqlite3.Row

print("== downloads ==")
for r in con.execute(
    "SELECT id, current_path, target_path, tab_url, site_url, mime_type FROM downloads"
):
    print(f"  #{r['id']} {r['target_path']}\n     from {r['site_url']} (tab: {r['tab_url']})"
          f"\n     mime: {r['mime_type']}")

print("\n== цепочка визитов dropvault / tender (по времени) ==")
rows = con.execute(
    "SELECT v.visit_time, u.url FROM visits v JOIN urls u ON u.id = v.url "
    "WHERE u.url LIKE '%dropvault%' OR u.url LIKE '%tender%' "
    "ORDER BY v.visit_time"
).fetchall()
for r in rows:
    print(f"  {r['visit_time']}  {r['url']}")

print("\n== всё содержимое downloads_url_chains ==")
for r in con.execute("SELECT * FROM downloads_url_chains"):
    print("  ", dict(r))
con.close()

# ---------- путь 2: XOR токена и ключа -------------------------------------
bm = json.loads((FILES / "Bookmarks").read_text(encoding="utf-8"))


def walk(node):
    if isinstance(node, dict):
        if node.get("type") == "url":
            yield node
        for v in node.values():
            yield from walk(v)
    elif isinstance(node, list):
        for v in node:
            yield from walk(v)


def b64url(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


print("\n== закладки на dropvault ==")
targets = {}
for entry in walk(bm["roots"]):
    url = entry["url"]
    if "dropvault.to/f/" not in url:
        continue
    print(f"  [{entry['name']}] {url}")
    file_id = url.split("/f/", 1)[1].split("#", 1)[0]
    k = re.search(r"#k=([A-Za-z0-9_-]+)", url)
    if k:
        targets[file_id] = k.group(1)

print("\n== поиск токенов d= в History ==")
con = sqlite3.connect(f"file:{FILES / 'History'}?mode=ro", uri=True)
tokens = {}
for (url,) in con.execute("SELECT url FROM urls WHERE url LIKE '%dropvault.to/f/%'"):
    m = re.search(r"/f/([0-9a-zA-Z]+)\?d=([A-Za-z0-9_-]+)", url)
    if m:
        tokens[m.group(1)] = m.group(2)
        print(f"  {m.group(1)}  d={m.group(2)}")
con.close()

print("\n== XOR токен d (History) ^ ключ k (Bookmarks) ==")
plaintexts = []
for fid, k in targets.items():
    d = tokens.get(fid)
    if not d:
        continue
    pt = bytes(x ^ y for x, y in zip(b64url(d), b64url(k)))
    text = pt.decode("utf-8", "replace")
    plaintexts.append(text)
    print(f"  [{fid}]\n    d = {d}\n    k = {k}\n    d^k = {text}")

m = next((re.search(r"GIS\{[^}]+\}", t) for t in plaintexts if "GIS{" in t), None)
print(f"\n[+] {m.group(0) if m else 'флаг не найден'}")
