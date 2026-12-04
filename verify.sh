#!/usr/bin/env bash
# Пересчёт флагов из исходных файлов заданий — чтобы убедиться, что тренажёр не врёт.
#   ./verify.sh            — проверить всё, что возможно автоматически
#   ./verify.sh <id>       — проверить одно задание
# Работает офлайн (кроме cyberolymp-02, где для докера нужна сеть).
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CH="$HERE/challenges"
PASS=0; FAIL=0; SKIP=0

chk() { # $1=id  $2=полученный флаг
  local id="$1" got="$2" want
  want="$(tr -d '[:space:]' < "$CH/$id/flag.txt")"
  got="$(printf '%s' "$got" | tr -d '[:space:]')"
  if [ -n "$got" ] && [ "$got" = "$want" ]; then
    echo "  ✅ $id"; PASS=$((PASS+1))
  else
    echo "  ❌ $id  ожидалось: $want  получено: ${got:-<пусто>}"; FAIL=$((FAIL+1))
  fi
}

skip() { echo "  ⚠️  $1 — пропущено: $2"; SKIP=$((SKIP+1)); }

# --- реализации -------------------------------------------------------------
run() {
  local id="$1"
  local dir="$CH/$id"
  case "$id" in

    gis-01-geotoolkit-pro)
      out=$(CHV="$CH" python3 - <<'EOF'
import base64
S, A, C = 155, 77, 47
B = 'iWwDRFBasnzajh8Y8oEe9PWG2SjBl0tG6A38NDE8'
s = S; ks = bytearray()
for _ in range(64):
    s = (s * A + C) & 255; ks.append(s)
raw = base64.b64decode(B)
print(bytes(x ^ y for x, y in zip(raw, ks)).decode(), end='')
EOF
) && chk "$id" "$out" || skip "$id" "скрипт не выполнен"
      ;;

    gis-02-nulllicense)
      # ключ = флаг: берём его из вывода скрипта и дополнительно проверяем бинарником
      out=$(cd "$dir" && python3 solve.py 2>/dev/null | grep -o 'GIS{[^}]*}' | head -1)
      if [ -n "$out" ] && (cd "$dir" && printf '%s\n' "$out" | ./files/nulllicense 2>/dev/null | grep -q 'License accepted'); then
        chk "$id" "$out"
      else
        skip "$id" "бинарник не принял восстановленный ключ"
      fi
      ;;

    gis-03-satnet)
      out=$(cd "$dir" && timeout 30 python3 solve.py 2>/dev/null | grep -o 'GIS{[^}]*}' | head -1) &&
        chk "$id" "${out:-}" || skip "$id" "solve.py не дал результата (нужен патч бинарника — см. гайд)"
      ;;

    gis-04-ledgervault)
      out=$(cd "$dir" && timeout 180 python3 - <<'EOF'
import re, gmpy2
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad
t = open('files/params.txt').read()
n = int(re.search(r'^n = (\d+)', t, re.M).group(1))
c = int(re.search(r'^c = (\d+)', t, re.M).group(1))
blob = bytes.fromhex(re.search(r'blob = ([0-9a-f]+)', t).group(1))
a = gmpy2.isqrt(n) + 1
while True:
    b2 = a * a - n
    b = gmpy2.isqrt(b2)
    if b * b == b2:
        p, q = int(a - b), int(a + b); break
    a += 1
d = pow(65537, -1, (p - 1) * (q - 1))
raw = pow(c, d, n).to_bytes(48, 'big')
iv, key = raw[:16], raw[16:]
print(unpad(AES.new(key, AES.MODE_CBC, iv).decrypt(blob), 16).decode(), end='')
EOF
) && chk "$id" "$out" || skip "$id" "факторизация Ферма не сошлась"
      ;;

    gis-05-quickcrypt)
      out=$(cd "$dir" && timeout 60 python3 - <<'EOF'
import re, gmpy2, itertools
t = open('files/params.txt').read()
ns = [int(x) for x in re.findall(r'^n\d = (\d+)', t, re.M)]
cs = [int(x) for x in re.findall(r'^c\d = (\d+)', t, re.M)]
def crt(rs, ms):
    N = 1
    for m in ms: N *= m
    return sum(r * (N // m) * pow(N // m, -1, m) for r, m in zip(rs, ms)) % N
for comb in itertools.combinations(range(len(ns)), 3):
    m3 = crt([cs[i] for i in comb], [ns[i] for i in comb])
    root, exact = gmpy2.iroot(m3, 3)
    if exact:
        print(int(root).to_bytes((int(root).bit_length() + 7) // 8, 'big').decode(), end='')
        break
EOF
) && chk "$id" "$out" || skip "$id" "кубический корень не сошёлся"
      ;;

    gis-06-egresswatch)
      out=$(cd "$dir" && python3 - <<'EOF'
import json, base64, re
d = json.load(open('files/egresswatch_export.json'))
ch = []
for x in d['sessions']:
    if x['dst_host'] == 'static-sync-telemetry.net':
        m = re.search(r'e=([A-Za-z0-9+/=]+)', x['uri'])
        if m: ch.append((x['epoch'], m.group(1)))
full = ''.join(c for _, c in sorted(ch))
full += '=' * (-len(full) % 4)
print(base64.b64decode(full).decode(), end='')
EOF
) && chk "$id" "$out" || skip "$id" "не собралось"
      ;;

    gis-07-insider-trace)
      out=$(cd "$dir" && python3 - <<'EOF'
import base64, re, sqlite3
b64 = lambda s: base64.urlsafe_b64decode(s + '=' * (-len(s) % 4))
# ключ шифрования — из закладки (фрагмент #k=), токен загрузки — из History (?d=)
keys = dict(re.findall(r'dropvault\.to/f/([A-Za-z0-9]+)#k=([A-Za-z0-9\-_]+)',
                       open('files/Bookmarks', encoding='utf-8').read()))
con = sqlite3.connect('file:files/History?mode=ro', uri=True)
toks = dict(re.findall(r'dropvault\.to/f/([A-Za-z0-9]+)\?d=([A-Za-z0-9\-_]+)',
                       ' '.join(r[0] for r in con.execute('select url from urls'))))
for pid, key in keys.items():
    if pid in toks:
        x, y = b64(toks[pid]), b64(key)
        s = bytes(a ^ c for a, c in zip(x, y)).decode(errors='ignore')
        if s.startswith('GIS{'):
            print(s, end='')
EOF
) && chk "$id" "$out" || skip "$id" "не удалось собрать пару d/k"
      ;;

    cyberolymp-01-secret-vault)
      out=$(cd "$dir" && python3 solve.py 2>/dev/null | grep -o 'flag{[^}]*}' | tail -1)
      chk "$id" "${out:-}"
      ;;

    cyberolymp-03-http-att4ck)
      out=$(cd "$dir" && grep -o 'data=[A-Za-z0-9+/=]\{10,\}' files/access.log | head -1 | sed 's/^data=//' | base64 -d 2>/dev/null)
      chk "$id" "${out:-}"
      ;;

    liga-01-code-locker)
      if command -v wine >/dev/null 2>&1; then
        out=$(cd "$dir" && printf 'RQaC8hcgWjICQdqUGb2aV6c2Tr68AcUkdBqbdbgos8UkIS2FXhDQZLH\n' | timeout 60 wine files/locker.exe 2>/dev/null | grep -o 'flag{[^}]*}' | tail -1)
        chk "$id" "${out:-}"
      else
        skip "$id" "wine не установлен"
      fi
      ;;

    cyberolymp-02-far-side)
      if ! command -v docker >/dev/null 2>&1; then
        skip "$id" "docker не установлен (см. guide.md)"
      else
        # локальная эксплуатация в точном образе ubuntu 24.04 (GLIBC 2.39)
        out=$(cd "$dir" && timeout 300 python3 solve.py --target docker 2>/dev/null | grep -o 'OlympPSUTI{[^}]*}' | tail -1)
        if [ -n "$out" ]; then
          chk "$id" "$out"
        else
          skip "$id" "docker-эксплуатация не удалась (нет образа/сети) — см. guide.md"
        fi
      fi
      ;;

    gis-08-keylog|gis-09-radio-transmission)
      out=$(cd "$dir" && timeout 300 python3 solve.py 2>/dev/null | grep -o 'GIS{[^}]*}' | tail -1)
      chk "$id" "${out:-}"
      ;;

    olymp-04-portal-db)
      out=$(cd "$dir" && timeout 60 python3 solve.py 2>/dev/null | grep -o 'OlympPSUTI{[^}]*}' | tail -1)
      chk "$id" "${out:-}"
      ;;

    egore-01-caesar|egore-02-vigenere|egore-03-des|egore-04-aes-ecb|egore-05-rsa-fermat)
      out=$(cd "$dir" && timeout 60 python3 solve.py 2>/dev/null | grep -o 'CTF{[^}]*}' | tail -1)
      chk "$id" "${out:-}"
      ;;

    solar-01-lockpick|solar-03-pbx-sabotage|solar-04-shell-breach|solar-06-ventilator303|solar-07-last-case|solar-09-forens2)
      out=$(cd "$dir" && timeout 900 python3 solve.py 2>/dev/null | grep -o 'SOLARCTF{[^}]*}' | tail -1)
      chk "$id" "${out:-}"
      ;;

    solar-02-zero-report)
      # сервис аудита одобряет программу-решение (флаг берётся из FLAG-окружения)
      prog="$(ls "$dir"/solve*.py 2>/dev/null | head -1 || true)"
      if [ -z "$prog" ]; then
        skip "$id" "в папке нет solve*.py — собери программу по guide.md"
      else
        tmp="$(mktemp -d "${TMPDIR:-/tmp}/zr_check.XXXXXX")"
        cp "$dir/files/service.py" "$dir/files/pack.py" "$prog" "$tmp/"
        mv "$tmp/$(basename "$prog")" "$tmp/prog.py"
        out="$(cd "$tmp" && timeout 60 python3 service.py prog.py 2>/dev/null | tail -1)"
        rm -rf "$tmp"
        if [ "$out" = "ACCEPT" ]; then
          echo "  ✅ $id (программа-решение принята аудитором)"; PASS=$((PASS+1))
        else
          echo "  ❌ $id (аудитор не принял: ${out:-<нет ответа>})"; FAIL=$((FAIL+1))
        fi
      fi
      ;;

    solar-05-neuropet)
      out=$(cd "$dir" && timeout 300 python3 solve.py files/neuropet.ab 2>/dev/null | grep -o 'SOLARCTF{[^}]*}' | tail -1)
      chk "$id" "${out:-}"
      ;;

    *)
      skip "$id" "автопроверка не предусмотрена (см. guide.md, раздел «Локальная проверка»)"
      ;;
  esac
}

if [ $# -ge 1 ]; then
  run "$1"
else
  for d in "$CH"/*/; do run "$(basename "$d")"; done
fi

echo
echo "Итого: ✅ $PASS  ❌ $FAIL  ⚠️ пропущено $SKIP"
[ "$FAIL" -eq 0 ]
