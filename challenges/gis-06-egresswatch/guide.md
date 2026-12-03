# EgressWatch — райтап

**Флаг:** `GIS{e676648e-6250-4039-949a-90c0e3c4996c}`

## Что за задача

Дан журнал исходящих соединений (`egresswatch_export.json`, 498 записей). Среди
обычного рабочего трафика (обновления ПО, почта, облака) спрятана серия коротких
HTTPS-запросов, которые уносят наружу флаг по кусочкам: каждый запрос содержит в
query-параметре `e=` фрагмент base64-строки.

Это типовая эксфильтрация «маленькими порциями» (HTTP beacons / data exfiltration):
данные дробятся, кодируются в base64 и уходят в безобидном на вид GET-запросе.

## Решение по шагам

### 1. Осмотреть журнал

```bash
python3 - <<'PY'
import json
from collections import Counter
d = json.load(open('files/egresswatch_export.json'))
print(d['total'], len(d['sessions']))
print(Counter(s['verdict'] for s in d['sessions']))
print(Counter(s['dst_host'] for s in d['sessions']).most_common(5))
PY
```

Видим 498 сессий и вердикты `allow` / `monitor` / `block`. Пять `block` — это
входящие SSH-пробы от `ext-scanner` (шум, к утечке не относятся).

### 2. Найти аномалию

Ищем записи, где URI содержит параметр `e=`:

```bash
python3 - <<'PY'
import json, re
d = json.load(open('files/egresswatch_export.json'))
for s in d['sessions']:
    if re.search(r'[?&]e=', s['uri']):
        print(s['epoch'], s['id'], s['src_host'], s['dst_host'], s['uri'])
PY
```

Все 12 таких запросов идут с `wks-fin-07` на `static-sync-telemetry.net`
(`185.220.101.44`), у них маленький `bytes_out` и категория `Uncategorized`.
Вердикт при этом `monitor`, а не `block` — поэтому утечка и не была остановлена
автоматически.

### 3. Склеить фрагменты

Важен порядок: сортируем по `epoch` (времени), а не по `id` — полагаться на
совпадение `id` с хронологией нельзя.

```bash
python3 - <<'PY'
import json, base64, re
from urllib.parse import parse_qs, urlparse

d = json.load(open('files/egresswatch_export.json'))
parts = []
for s in d['sessions']:
    if s['dst_host'] != 'static-sync-telemetry.net':
        continue
    frag = parse_qs(urlparse(s['uri']).query).get('e', [None])[0]
    if frag:
        parts.append((s['epoch'], frag))

parts.sort()
blob = ''.join(frag for _, frag in parts)
print(blob)
blob += '=' * (-len(blob) % 4)          # добить base64-padding
print(base64.b64decode(blob).decode())
PY
```

Склейка:

```
R0lTe2U2NzY2NDhlLTYyNTAtNDAzOS05NDlhLTkwYzBlM2M0OTk2Y30
```

После base64-декодирования получаем флаг. Он же выдаётся готовым скриптом:

```bash
python3 solve.py
# ...
# [+] GIS{e676648e-6250-4039-949a-90c0e3c4996c}
```

## Подводные камни

- **Не все `block` — инцидент.** Пять заблокированных записей — входящий
  SSH-скан, это отвлекающий шум.
- **Порядок фрагментов.** Используйте `epoch`; поле `id` в этом дампе случайно
  тоже монотонно, но это не гарантия.
- **base64 без padding.** Фрагменты по 4 символа, итоговая длина может не быть
  кратной 4 — обязательно добавьте `=` до кратности 4.
- **Один и тот же хост — не обязательно один инцидент.** Проверяйте
  `src_host`: все фрагменты идут с одной станции `wks-fin-07`.
- **`verdict: monitor` не равно «безопасно».** Именно этот вердикт маскирует
  эксфильтрацию.

## Локальная проверка

```bash
cd challenges/gis-06-egresswatch
python3 solve.py
```

Ожидаемый результат:

```
[*] сессий: 498, всего записей: 498
[*] хосты с параметром e=: {'static-sync-telemetry.net': 12}
[*] подозрительный хост: static-sync-telemetry.net  (всего сессий на него: 12)
...
[+] GIS{e676648e-6250-4039-949a-90c0e3c4996c}
```

Сверить с эталоном:

```bash
python3 solve.py | grep -F "$(cat flag.txt)" && echo OK
```
