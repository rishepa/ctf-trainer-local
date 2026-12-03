# Insider Trace — райтап

**Флаг:** `GIS{c0rr3l4te_br0wser_4rt1f4cts}`

## Что за задача

Дан фрагмент профиля Chrome (`Bookmarks`, `History`, `Preferences`, `README.txt`).
Нужно восстановить, что сотрудник сделал с тендерной документацией. Сюжет
типовой для insider threat: файл скачали с корпоративного портала, загрузили на
анонимный файлообменник, а «ключ» к загруженному файлу сохранили в закладку.

Флаг получается не из одного артефакта, а из **корреляции двух**: токен загрузки
`d=…` есть в `History`, ключ `#k=…` — в `Bookmarks`. XOR этих двух base64url-строк
даёт сообщение.

## Решение по шагам

### 1. Что вообще есть в профиле

```bash
cd challenges/gis-07-insider-trace
file files/*
cat files/README.txt
cat files/Preferences
sqlite3 files/History '.tables'
```

`README.txt` подтверждает, что это каталог `Default` профиля Chrome, а
`Preferences` — профиль пользователя «Иван» с каталогом загрузок
`/home/isokolov/Downloads`.

### 2. Кто и что скачал (`downloads`)

```bash
sqlite3 -header -column files/History \
  "SELECT id, target_path, tab_url, site_url, mime_type FROM downloads;"
```

Результат:

```
id  target_path                                    tab_url                                  site_url                   mime_type
1   /home/isokolov/Downloads/tender_export_2026.7z https://corp-portal.local/reports/tender  https://corp-portal.local/ application/x-7z-compressed
2   /home/isokolov/Downloads/zoom_amd64.deb        https://zoom.us/download                  https://zoom.us/            application/x-debian-package
```

Первый файл — та самая тендерная выгрузка (`tender_export_2026.7z`). Второй
(`zoom_amd64.deb`) — обычная рабочая загрузка, отвлекающая.

### 3. Что было после скачивания (`urls` + `visits`)

```bash
sqlite3 -header -column files/History \
  "SELECT v.visit_time, u.url
     FROM visits v JOIN urls u ON u.id = v.url
    WHERE u.url LIKE '%dropvault%' OR u.url LIKE '%tender%'
    ORDER BY v.visit_time;"
```

Хронология (время Chrome — микросекунды с 1 января 1601 года):

```
13424385840000000  https://dropvault.to/
13424385960000000  https://dropvault.to/upload
13424386080000000  https://dropvault.to/f/aa11bb?d=APggCqZaJ2hxNG6Em0kPC8-cNwi1L13uNLrPaIq1UQ
13424522520000000  https://corp-portal.local/reports/tender
13424522940000000  https://dropvault.to/
13424523120000000  https://dropvault.to/upload
13424523240000000  https://dropvault.to/f/7fX2k9?d=9a9a9bnXap6CbHqVfVQ9G4OfBbrteVfoZDleybGFKZc
```

Видно два эпизода: сначала кто-то загрузил файл `aa11bb`, затем — уже после
скачивания тендерной выгрузки — файл `7fX2k9`. Второй эпизод и есть утечка.

Перевести время в привычное:

```python
from datetime import datetime, timezone
t = 13424523240000000
print(datetime.fromtimestamp(t / 1e6 - 11644473600, timezone.utc))
# 2026-05-29 10:14:00+00:00
```

### 4. Найти ключ в закладках

`Bookmarks` — обычный JSON. Разбор:

```bash
python3 - <<'PY'
import json
b = json.load(open('files/Bookmarks'))

def walk(node):
    if isinstance(node, dict):
        if node.get('type') == 'url':
            yield node
        for v in node.values():
            yield from walk(v)
    elif isinstance(node, list):
        for v in node:
            yield from walk(v)

for e in walk(b['roots']):
    if 'dropvault.to/f/' in e['url']:
        print(e['name'], e['url'])
PY
```

```
backup https://dropvault.to/f/7fX2k9#k=suYJjtrnGOyxAE7hGAtfabPodt-fJmOaEAg4_dLxWuo
vac    https://dropvault.to/f/aa11bb#k=cJ1Seck0RgQuQg_n-j1mZKHDR2DaWzKda4j_WrzaOg
```

Закладка `backup` указывает на тот же файл `7fX2k9`, что и подозрительный визит,
и хранит ключ `k`. Закладка `vac` — отвлекающая (личные фото).

### 5. XOR токена и ключа

`d` и `k` — base64url-кодированные 32-байтовые значения. Восстанавливаем:

```bash
python3 - <<'PY'
import base64
def b64url(s):
    return base64.urlsafe_b64decode(s + '=' * (-len(s) % 4))

d = '9a9a9bnXap6CbHqVfVQ9G4OfBbrteVfoZDleybGFKZc'
k = 'suYJjtrnGOyxAE7hGAtfabPodt-fJmOaEAg4_dLxWuo'
print(bytes(x ^ y for x, y in zip(b64url(d), b64url(k))).decode())
PY
```

```
GIS{c0rr3l4te_br0wser_4rt1f4cts}
```

Для второй пары (`aa11bb`) XOR даёт `personal_vacation_photos_2026ok` — это
подтверждает, что схема понята верно, но к флагу не относится.

Готовый скрипт делает всё сразу:

```bash
python3 solve.py
```

## Подводные камни

- **Флаг не лежит целиком ни в одном файле.** Нужна именно корреляция
  `History` (токен `d`) + `Bookmarks` (ключ `k`).
- **Base64url, а не обычный base64.** В строках есть `-` и `_`; используйте
  `base64.urlsafe_b64decode`, иначе получите `binascii.Error`.
- **Padding.** Длина строк 43 символа — добавьте `=` до кратности 4.
- **Фрагмент `#k=…` не отправляется на сервер.** Поэтому его нет в `History`;
  он сохраняется только в закладке.
- **Два похожих эпизода.** Пара `aa11bb` — отвлекающая, не перепутайте с
  `7fX2k9`.
- **Время Chrome** — микросекунды с 1601-01-01, а не Unix epoch. Для сортировки
  это не важно, но при ручном анализе легко ошибиться.
- **Открывайте базу read-only** (`mode=ro`), чтобы случайно не изменить
  артефакт; в этой копии WAL-файлов нет.

## Локальная проверка

```bash
cd challenges/gis-07-insider-trace
python3 solve.py
```

Ожидаемые ключевые строки:

```
  [7fX2k9]
    d = 9a9a9bnXap6CbHqVfVQ9G4OfBbrteVfoZDleybGFKZc
    k = suYJjtrnGOyxAE7hGAtfabPodt-fJmOaEAg4_dLxWuo
    d^k = GIS{c0rr3l4te_br0wser_4rt1f4cts}
  [aa11bb]
    ...
    d^k = personal_vacation_photos_2026ok

[+] GIS{c0rr3l4te_br0wser_4rt1f4cts}
```

Сверить с эталоном:

```bash
python3 solve.py | grep -F "$(cat flag.txt)" && echo OK
```
