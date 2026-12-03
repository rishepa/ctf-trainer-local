# SatNet — райтап

**Флаг:** `GIS{aea70d81936c0878b7e50add557d2f25}`

## Что за задача
`satnet-validator` — валидатор телеметрии. Он генерирует 8-байтный nonce,
печатает его hex-ом, читает 16 hex-символов (8 байт) «токена» и сравнивает с
ответом, который вычисляет **самомодифицирующийся код** из трёх стадий. Если
ответ верный, бинарник печатает `link secret: <флаг>`.

Оригинальный сервис был живым (`nc 87.228.10.172 10005`), но задача полностью
решается офлайн: логика ответа зашита в бинарник. Для локального запуска нужно
лишь перенаправить чтение секрета с абсолютного `/flag.txt` на локальный файл.

## Решение по шагам

### 1. Разведка бинарника

```bash
cd challenges/gis-03-satnet
file files/satnet-validator
strings -a files/satnet-validator
```

Фактический вывод `file`:

```
files/satnet-validator: ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, BuildID[sha1]=e9a48fdd96955c557174540b72838afc1a6757e8, for GNU/Linux 3.2.0, stripped
```

Интересные строки:

```
=== SatNet Telemetry Link Validator ===
/flag.txt
link secret unavailable on this node
link secret: %s
/dev/urandom
Provide the session auth token to establish the telemetry link.
nonce:
%02x
token>
AUTH OK. Telemetry link established.
AUTH FAILED. Invalid session token.
```

Видно: nonce берётся из `/dev/urandom`, секрет — из `/flag.txt`, ответ читается
как hex. `readelf -S` показывает `.text` с `0x10e0` и `.rodata` с `0x2000`;
строка `/flag.txt` лежит по файловому смещению `0x204a`.

### 2. Три стадии

По райтапу и дизассемблеру:

1. `main` читает 8 байт из `/dev/urandom`, печатает `nonce: <hex>`, читает
   строку и разбирает 16 hex → 8 байт токена.
2. Функция по адресу `0x11c9` делает страницу кода RWX (`mprotect`) и
   XOR-расшифровывает следующую секцию кода.
3. Функция по адресу `0x1247` считает контрольную сумму
   `b = (b*31 + byte) & 0xFF` с начальным `0xa5` — это ключ для следующей
   стадии.

Цепочка расшифровки:

- секция `k7` (смещение `0x17e4`) расшифровывается XOR-ом с суммой баннера
  `"=== SatNet Telemetry Link Validator ==="`; получается ключ `0x51`;
- `k7` считает 16-битное состояние из nonce и кладёт его в `0x4098`;
- затем `k7` считает сумму **своего уже расшифрованного кода** → ключ `0x0a`
  и расшифровывает секцию `k9` (смещение `0x167b`);
- `k9` — 16-битный LFSR (тапы 15, 13, 12, 10; 11 тактов на байт) — генерирует
  8 байт ответа и сравнивает их с вводом через `memcmp`.

### 3. Восстановленные стадии на Python

**Стадия 1 — состояние из nonce:**

```python
def rol16(x, n):
    return ((x << n) | (x >> (16 - n))) & 0xFFFF

def stage1(nonce):
    s = 0x9e37
    for b in nonce:
        s ^= b
        s = rol16(s, 3)
        s = (s + ((s >> 5) ^ 0x2545)) & 0xFFFF
    return s
```

**Стадия 2 — LFSR-генерация токена:**

```python
def stage2(s, nonce):
    out = bytearray(8)
    for i in range(8):
        for _ in range(11):
            bit = ((s >> 15) ^ (s >> 13) ^ (s >> 12) ^ (s >> 10)) & 1
            s = ((s << 1) | bit) & 0xFFFF
        b0 = (s >> 2) & 1
        b1 = (s >> 4) & 1
        b2 = (s >> 7) & 1
        b3 = (s >> 11) & 1
        b4 = (s >> 14) & 1
        ob = (b1 & b4) ^ (b1 & b2) ^ b0 ^ (b3 & b4)
        byte2 = (s ^ (s >> 8)) & 0xFF
        out[i] = (nonce[i] ^ byte2 ^ ((i * 0x53 + 0x11) & 0xFF) ^ (ob << 5)) & 0xFF
    return bytes(out)
```

Токен = `stage2(stage1(nonce), nonce)`, отправляется как 16 hex-символов.

### 4. Локальный запуск без сети

В оригинале жёстко прописан `/flag.txt`. Чтобы не трогать `files/`, делаем копию
`satnet-validator.local` и заменяем путь **байт-в-байт по длине**:

```
было:  b"/flag.txt\x00"   (10 байт)
стало: b"flag.txt\x00\x00" (10 байт)
```

Так `.rodata` не сдвигается и rip-relative ссылки не ломаются. Затем запускаем
копию с `cwd` = папка задания, где лежит `flag.txt`:

```bash
cd challenges/gis-03-satnet

python3 - <<'EOF'
from pathlib import Path
b = Path('files/satnet-validator').read_bytes()
old = b'/flag.txt\x00'
new = b'flag.txt\x00\x00'
assert old in b and len(old) == len(new)
p = b.replace(old, new)
assert len(p) == len(b)
Path('satnet-validator.local').write_bytes(p)
Path('satnet-validator.local').chmod(0o755)
EOF

./satnet-validator.local
```

Бинарник спросит nonce и токен. В `solve.py` всё автоматизировано: он сам
готовит подпатченную копию, читает nonce, считает токен, отправляет его и
печатает ответ.

```bash
python3 solve.py
```

Фактический вывод:

```
patched binary = satnet-validator.local (14680 байт, /flag.txt -> flag.txt)
nonce = c73da98afaa196b7
token = 69ee422f93bfc5e8
--- вывод satnet-validator.local ---
=== SatNet Telemetry Link Validator ===
Provide the session auth token to establish the telemetry link.
nonce: c73da98afaa196b7
token> AUTH OK. Telemetry link established.
link secret: GIS{aea70d81936c0878b7e50add557d2f25}
--- конец вывода ---
```

Nonce случайный при каждом запуске, поэтому `nonce`/`token` в твоём прогоне
будут другими — важен ответ `AUTH OK` и строка `link secret`.

### 5. Почему это работает

Патч не меняет логику: он только превращает абсолютный путь `/flag.txt` в
относительный `flag.txt`. Программа делает `fopen(path, "r")`; при `cwd` =
папка задания открывается локальный `flag.txt`. В папке есть и `files/flag.txt`
(копия секрета), но подпатченный бинарник читает именно `./flag.txt` из `cwd`.

## Подводные камни

- **Патч должен сохранять длину.** Если заменить `/flag.txt` (9 байт) на
  `flag.txt\0\0` (10 байт) через `replace(b'/flag.txt', ...)`, файл станет
  длиннее на 1 байт. Все последующие секции сдвинутся, а заголовок ELF и
  rip-relative ссылки останутся старыми — бинарник сломается. Правильно:
  `b'/flag.txt\x00'` → `b'flag.txt\x00\x00'`, ровно 10 → 10 байт.
- **Запускать из правильной директории.** `flag.txt` ищется относительно `cwd`.
  Если запустить копию из `files/`, там тоже есть `flag.txt`, но лучше держать
  `cwd` = корень задания, как делает `solve.py`.
- **Nonce одноразовый.** Он читается из `/dev/urandom`, поэтому ответ нельзя
  захардкодить; каждый запуск считает новый токен.
- **Токен — ровно 16 hex-символов.** 8 байт, иначе разбор ввода не даст
  ожидаемый `memcmp`.
- **Не читайте stdout через `read()` до появления `token>`.** Бинарник пишет
  приглашение без перевода строки и ждёт ввод; надёжнее читать по одному байту
  до `token>` (так и сделано в `solve.py`), иначе можно получить взаимную
  блокировку.
- **Самомодифицирующийся код.** Статически видна только первая стадия; ключи
  расшифровки вычисляются из баннера и из уже расшифрованного кода. Поэтому
  алгоритм восстанавливают трассировкой/эмуляцией, а не простым чтением
  дизассемблера.
- **Живой сервис не нужен.** Всё, что делает сервис, повторяется локально:
  nonce → stage1 → stage2 → hex. Сеть может быть недоступна.

## Локальная проверка

```bash
cd challenges/gis-03-satnet
python3 solve.py
```

Фактический результат:

```
patched binary = satnet-validator.local (14680 байт, /flag.txt -> flag.txt)
nonce = c73da98afaa196b7
token = 69ee422f93bfc5e8
...
nonce: c73da98afaa196b7
token> AUTH OK. Telemetry link established.
link secret: GIS{aea70d81936c0878b7e50add557d2f25}
```

Проверка, что `files/` не изменён: `git`/`sha256sum` до и после; `solve.py`
пишет только `satnet-validator.local` в корень задания.
