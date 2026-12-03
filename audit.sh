#!/usr/bin/env bash
# Аудит «спойлеро-безопасности»: в task.md не должно быть флагов.
#   ./audit.sh
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
bad=0
while IFS=$'\t' read -r id flag; do
  f="$HERE/challenges/$id/task.md"
  [ -f "$f" ] || continue
  if grep -qF -- "$flag" "$f"; then
    echo "❌ СПОЙЛЕР в task.md: $id"
    bad=$((bad+1))
  fi
done < <(python3 - "$HERE/challenges.json" <<'EOF'
import json, sys
for c in json.load(open(sys.argv[1]))["challenges"]:
    print(f"{c['id']}\t{c['flag']}")
EOF
)
# проверяем, что у каждого задания есть обязательные файлы
for d in "$HERE"/challenges/*/; do
  id="$(basename "$d")"
  for need in task.md flag.txt files; do
    [ -e "$d/$need" ] || { echo "⚠️  $id: нет $need"; bad=$((bad+1)); }
  done
done
[ "$bad" -eq 0 ] && echo "✅ Аудит пройден: спойлеров в task.md нет, структура полная"
exit "$bad"
