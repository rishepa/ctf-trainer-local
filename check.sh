#!/usr/bin/env bash
# Локальная проверка флагов тренажёра.
#
#   ./check.sh                 — список заданий
#   ./check.sh <id> <флаг>     — проверить ответ по заданию
#   ./check.sh <флаг>          — найти, какому заданию соответствует ответ
#
# Работает офлайн, флаг читается из challenges.json.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
J="$HERE/challenges.json"

py() { python3 "$@"; }

list() {
  python3 - "$J" <<'EOF'
import json, sys
d = json.load(open(sys.argv[1]))
print(f"{'ID':<32} {'КАТЕГОРИЯ':<10} {'БАЛЛЫ':>5}  НАЗВАНИЕ")
print("-" * 92)
for c in d["challenges"]:
    pts = str(c['points']) if c.get('points') is not None else "—"
    print(f"{c['id']:<32} {c['category']:<20} {pts:>5}  {c['title']}")
print("-" * 92)
print(f"Всего заданий: {len(d['challenges'])}")
EOF
}

get_flag() { # $1 = id
  python3 - "$J" "$1" <<'EOF'
import json, sys
d = json.load(open(sys.argv[1]))
for c in d["challenges"]:
    if c["id"] == sys.argv[2]:
        print(c["flag"]); sys.exit(0)
sys.exit(f"нет такого задания: {sys.argv[2]}")
EOF
}

norm() { printf '%s' "$1" | tr -d '[:space:]'; }

[ $# -eq 0 ] && { list; exit 0; }

if [ $# -eq 1 ]; then
  # поиск по всем заданиям
  got="$(norm "$1")"
  found=0
  while IFS=$'\t' read -r id flag; do
    if [ "$(norm "$flag")" = "$got" ]; then
      echo "✅ ВЕРНО — $id"
      found=1
    fi
  done < <(python3 - "$J" <<'EOF'
import json, sys
for c in json.load(open(sys.argv[1]))["challenges"]:
    print(f"{c['id']}\t{c['flag']}")
EOF
)
  [ "$found" -eq 1 ] || { echo "❌ Ни одно задание не совпало"; exit 1; }
  exit 0
fi

id="$1"; shift
got="$(norm "$*")"
want="$(norm "$(get_flag "$id")")"
if [ "$got" = "$want" ]; then
  echo "✅ ВЕРНО — $id"
else
  echo "❌ НЕВЕРНО — $id"
  echo "   ожидается формат: $(python3 - "$J" "$id" <<'EOF'
import json,sys
for c in json.load(open(sys.argv[1]))["challenges"]:
    if c["id"]==sys.argv[2]: print(c["flag_format"])
EOF
)"
  exit 1
fi
