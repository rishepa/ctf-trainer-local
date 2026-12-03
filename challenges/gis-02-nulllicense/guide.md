# NullLicense — райтап

**Флаг:** `GIS{vm_l00p_br4nch_f33db4ck_r3v}`

## Что за задача
`nulllicense` — stripped PIE-бинарник, который просит license key. Внутри нет
обычной проверки «сравнить строку»: программа содержит **самодельную байткод-VM**
(интерпретатор + программа + таблица данных). Нужно понять семантику опкодов,
восстановить алгоритм проверки и обратить его.

## Решение по шагам

### 1. Разведка

```bash
cd challenges/gis-02-nulllicense
file files/nulllicense
strings -a files/nulllicense | grep -Ei 'valid|license|accepted'
```

Фактический вывод:

```
files/nulllicense: ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, BuildID[sha1]=7d493f218315d6251dc33a5766d5126046cf215f, for GNU/Linux 3.2.0, stripped
NullLicense Engine v1.3
Enter license key:
Invalid license key.
License accepted. Thank you for choosing NullLicense.
```

Запуск без ввода и с мусором:

```
$ ./files/nulllicense </dev/null
NullLicense Engine v1.3
Enter license key: no input

$ printf 'AAAA\n' | ./files/nulllicense
NullLicense Engine v1.3
Enter license key: Invalid license key.
```

### 2. Где лежит «движок»

По райтапу и подтверждению через `objdump`:

| объект | адрес | размер |
|---|---|---|
| функция-интерпретатор VM | `0x1228` | — |
| байткод программы | `0x2020` | 65 байт |
| «память» VM / таблица данных | `0x2080` | 34 байта |

Посмотреть байткод и таблицу можно так:

```bash
objdump -d --start-address=0x1228 --stop-address=0x1900 files/nulllicense
xxd -s 0x2020 -l 0x90 files/nulllicense
```

Фактический дамп (фрагмент):

```
00002020: 1120 1100 1322 3340 1100 1312 1101 1323  . ..."3@.......#
...
00002080: 003c 3f2b dc1a a983 c4c2 1e5b fa22 f9db  .<?+.......[."..
00002090: f089 a903 c392 e15b e36b e0e1 b2fa c951  .......[.k.....Q
000020a0: f103                                     ..
```

То есть `data = bytes[0x2080:0x2080+34]`:

```
00 3c 3f 2b dc 1a a9 83 c4 c2 1e 5b fa 22 f9 db
f0 89 a9 03 c3 92 e1 5b e3 6b e0 e1 b2 fa c9 51
f1 03
```

### 3. Семантика опкодов

Опкоды восстановлены вручную по дизассемблеру интерпретатора:

| опкод | действие |
|---|---|
| `0x11` | push-imm (следующий байт — константа) |
| `0x12` | load-input[i] |
| `0x13` | load-data[i] |
| `0x14` | store-data[i] |
| `0x21` | add |
| `0x22` | sub |
| `0x23` | xor |
| `0x24` | rol |
| `0x25` | and |
| `0x31` | eq-check |
| `0x32` | jmp |
| `0x33` | brz |
| `0x34` | dup |
| `0x35` | drop |
| `0x3f` | halt |

### 4. Восстановленный алгоритм проверки

Трассировка программы даёт для `c = 0..31`:

```python
x = prev ^ input[c]
if c & 1:
    y = rol(x, 3) ^ 0x5b
else:
    y = (x + 0x27) ^ 0x9d
assert y == data[c + 2]     # иначе "Invalid license key"
prev = input[c]             # стартовое prev = data[1] = 0x3c
```

Здесь `rol` — циклический сдвиг 8-битного значения влево, `input` — 32-байтовый
ключ, `data` — таблица из 34 байт. Первые два байта таблицы (`0x00`, `0x3c`) —
служебные: `data[1]` задаёт начальный `prev`.

### 5. Обращение алгоритма

Для чётного `c`:

```
x = ((data[c+2] ^ 0x9d) - 0x27) & 0xFF
```

Для нечётного `c`:

```
x = ror(data[c+2] ^ 0x5b, 3)
```

После этого `input[c] = x ^ prev`, а `prev` обновляется на найденный байт.

```python
def ror(x, n):
    return ((x >> n) | (x << (8 - n))) & 0xFF

prev = data[1]          # 0x3c
key = []
for c in range(32):
    e = data[c + 2]
    if c % 2 == 0:
        x = ((e ^ 0x9d) - 0x27) & 0xFF
    else:
        x = ror(e ^ 0x5b, 3)
    ch = x ^ prev
    key.append(ch)
    prev = ch

print(bytes(key).decode())
```

Результат: `GIS{vm_l00p_br4nch_f33db4ck_r3v}` — ровно 32 байта.

### 6. Полный прогон на бинарнике

В `solve.py` таблица читается **из самого файла** по смещению `0x2080`, затем
ключ восстанавливается и подаётся на stdin настоящему `files/nulllicense`.
Скрипт также делает прямой прогон алгоритма для самопроверки.

```bash
python3 solve.py
```

Фактический вывод:

```
data[2:34] = 3f 2b dc 1a a9 83 c4 c2 1e 5b fa 22 f9 db f0 89 a9 03 c3 92 e1 5b e3 6b e0 e1 b2 fa c9 51 f1 03
key        = GIS{vm_l00p_br4nch_f33db4ck_r3v}
len        = 32
forward    = True
--- вывод files/nulllicense ---
NullLicense Engine v1.3
Enter license key: License accepted. Thank you for choosing NullLicense.
--- конец вывода ---
binary accepted = True
```

## Подводные камни

- **Это не обычный crackme со сравнением строк.** Ключ не лежит в бинарнике в
  готовом виде: его надо собрать, обратив преобразование VM.
- **Начальный `prev` — `data[1] = 0x3c`, а не `0`.** Если начать с нуля,
  первый байт ключа будет неверным и дальше всё «поедет».
- **Разные ветки для чётных и нечётных `c`.** В прямом алгоритме при `c & 1`
  используется `rol(x,3) ^ 0x5b`, иначе `(x + 0x27) ^ 0x9d`. При обращении
  соответственно `ror` и вычитание.
- **Маскировка до 8 бит.** Все операции (`rol`, `ror`, `add`, `xor`) нужно
  маскировать `& 0xFF`, иначе Python даст «лишние» старшие биты.
- **`data[c+2]`, а не `data[c]`.** Первые два байта таблицы служебные; сдвиг
  на 2 — частая ошибка.
- **PIE/stripped не мешает.** Адреса из райтапа — это смещения в файле; при
  статическом анализе (objdump/rizin) они совпадают, потому что база PIE — 0.
- **Ввод читается через `fgets`.** Перевод строки не обязателен (EOF тоже
  подходит), но `solve.py` подаёт ключ с `\n` для единообразия с ручным вводом.

## Локальная проверка

```bash
cd challenges/gis-02-nulllicense
python3 solve.py
```

Фактический результат:

```
key        = GIS{vm_l00p_br4nch_f33db4ck_r3v}
len        = 32
forward    = True
...
NullLicense Engine v1.3
Enter license key: License accepted. Thank you for choosing NullLicense.
binary accepted = True
```

Ручная проверка:

```bash
printf 'GIS{vm_l00p_br4nch_f33db4ck_r3v}\n' | ./files/nulllicense
# License accepted. Thank you for choosing NullLicense.
```
