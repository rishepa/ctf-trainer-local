#!/usr/bin/env bash
# Запуск веб-интерфейса тренажёра.
#   ./web.sh                 → http://127.0.0.1:8765 и открыть браузер
#   ./web.sh --port 9000     → другой порт
#   ./web.sh --no-open       → не открывать браузер
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
exec python3 -u web/server.py "$@"
