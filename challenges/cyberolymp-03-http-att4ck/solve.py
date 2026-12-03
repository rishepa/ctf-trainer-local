#!/usr/bin/env python3
"""HTTP ATT4CK (CyberOlymp, forensic 500) — решатель.

Ищет в Apache combined-логе единственный успешный (200) запрос к скрытой
директории /internal/docs и декодирует base64 из параметра data.

Запуск:  python3 solve.py [путь/к/access.log]
"""

import base64
import re
import sys
from collections import Counter
from pathlib import Path

BASE = Path(__file__).resolve().parent
DEFAULT_LOG = BASE / "files" / "access.log"


def main() -> None:
    log_path = Path(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT_LOG
    if not log_path.exists():
        sys.exit(f"[!] нет файла: {log_path}")

    lines = log_path.read_text(errors="replace").splitlines()
    print(f"[+] строк в логе: {len(lines)}")

    # Кто сколько запросов сделал — сразу видно три шумных сканера.
    per_ip = Counter(line.split(" ", 1)[0] for line in lines if line)
    print("[+] топ IP по числу запросов:")
    for ip, cnt in per_ip.most_common(5):
        print(f"    {ip:16s} {cnt}")

    # Нас интересуют только успешные обращения к /internal/docs.
    hits = [
        line
        for line in lines
        if "/internal/docs" in line and "data=" in line and re.search(r'"\s+200\s+', line)
    ]
    if not hits:
        sys.exit("[!] не нашёл успешный запрос к /internal/docs")

    for line in hits:
        print(f"[+] запрос: {line}")
        m = re.search(r"[?&]data=([A-Za-z0-9+/=]+)", line)
        if not m:
            continue
        raw = m.group(1)
        try:
            flag = base64.b64decode(raw, validate=True).decode()
        except Exception as exc:  # noqa: BLE001
            print(f"[!] base64 не декодируется: {exc}", file=sys.stderr)
            continue
        print(f"[+] data (base64): {raw}")
        print(f"[+] ФЛАГ: {flag}")


if __name__ == "__main__":
    main()
