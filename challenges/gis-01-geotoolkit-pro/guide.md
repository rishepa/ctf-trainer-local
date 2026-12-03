# GeoToolkit Pro — райтап

**Флаг:** `GIS{r3v_lcg_x0r_k3yg3n_unp4ck}`

## Что за задача
Дан stripped ELF `geotoolkit-pro`, который при запуске представляется триал-версией
и просит license key. Внутри — PyInstaller onefile: питоновский код упакован в
исполняемый файл, а в нём захардкожены и «шифртекст» ключа, и алгоритм его
восстановления. Нужно распаковать приложение, вытащить `main.pyc`, разобрать
байткод и воспроизвести генерацию ключа.

## Решение по шагам

### 1. Разведка

```bash
cd challenges/gis-01-geotoolkit-pro
file files/geotoolkit-pro
strings -a files/geotoolkit-pro | grep -E 'PyInstaller|_MEIPASS|PYZ' | head
```

Фактический вывод:

```
files/geotoolkit-pro: ELF 64-bit LSB executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, for GNU/Linux 3.2.0, BuildID[sha1]=59f7026dd9fa459f25f0b2ee08ddc2bc94d444af, stripped
...
_MEIPASS
PYZ.
```

Строки `_MEIPASS`, `PYZ`, `Could not load PyInstaller's embedded PKG archive`
однозначно говорят: это **PyInstaller onefile**.

### 2. Распаковка PyInstaller

Работаем во временной подпапке, чтобы не мусорить в `files/`:

```bash
cd challenges/gis-01-geotoolkit-pro
mkdir -p _extract_tmp && cd _extract_tmp
pyinstxtractor-ng ../files/geotoolkit-pro
```

(После разбора `_extract_tmp` можно удалить: `cd .. && rm -rf _extract_tmp`.)

Фактический вывод (сокращённо):

```
[+] Processing .../files/geotoolkit-pro
[+] Pyinstaller version: 2.1+
[+] Python version: 3.12
[+] Length of package: 7395372 bytes
[+] Found 29 files in CArchive
[+] Possible entry point: pyiboot01_bootstrap.pyc
[+] Possible entry point: main.pyc
[+] Found 102 files in PYZ archive
[+] Successfully extracted pyinstaller archive: .../files/geotoolkit-pro
```

Появляется каталог `geotoolkit-pro_extracted/`, внутри — `main.pyc` (Python 3.12).

### 3. Дизассемблирование `main.pyc`

`main.pyc` — байткод CPython 3.12, поэтому нужен `xdis` (обычный `dis` из Python
3.14 его не прочитает). Запускать разбор нужно **не из каталога распаковки**:
там лежат `struct.pyc` и другие модули, которые перекроют stdlib.

```python
from xdis import load_module

path = 'geotoolkit-pro_extracted/main.pyc'
version, timestamp, magic_int, co = load_module(path)[:4]
print(version, magic_int)
for c in co.co_consts:
    print(repr(c)[:200])
print(co.co_names)
```

Фактический вывод:

```
(3, 12, 0) 3531
'GeoToolkit Pro - trial build.\n\nThis is the trial edition...'
0
None
155
77
47
54
30
'iWwDRFBasnzajh8Y8oEe9PWG2SjBl0tG6A38NDE8'
<Code311 code object _keystream ...>
<Code311 code object _unlock ...>
<Code311 code object verify ...>
<Code311 code object banner ...>
<Code311 code object main ...>
'__main__'
names ('__doc__', 'base64', 'sys', '_SEED', '_A', '_C', '_CHK', '_LEN', '_BLOB', '_keystream', '_unlock', 'verify', 'banner', 'main', '__name__', 'exit')
```

Константы:

| имя | значение |
|---|---|
| `_SEED` | `155` |
| `_A` | `77` |
| `_C` | `47` |
| `_CHK` | `54` |
| `_LEN` | `30` |
| `_BLOB` | `iWwDRFBasnzajh8Y8oEe9PWG2SjBl0tG6A38NDE8` |

### 4. Логика проверки

Из байткода восстанавливаются три функции:

```python
def _keystream(n):
    s = _SEED              # 155
    out = bytearray()
    for _ in range(n):
        s = (s * _A + _C) & 255   # LCG: s = (s*77 + 47) mod 256
        out.append(s)
    return bytes(out)

def _unlock():
    raw = base64.b64decode(_BLOB)
    ks = _keystream(len(raw))
    return bytes(a ^ b for a, b in zip(raw, ks)).decode()

def verify(candidate):
    if len(candidate) != _LEN:                    # 30
        return False
    if (sum(candidate.encode()) & 255) != _CHK:   # 54
        return False
    return candidate == _unlock()
```

То есть ключ — это просто `base64(_BLOB) XOR LCG-keystream`. Никакого перебора
не нужно: алгоритм полностью детерминирован.

### 5. Воспроизведение

```python
import base64
_SEED, _A, _C = 155, 77, 47
_BLOB = 'iWwDRFBasnzajh8Y8oEe9PWG2SjBl0tG6A38NDE8'

s = _SEED
ks = bytearray()
for _ in range(len(base64.b64decode(_BLOB))):
    s = (s * _A + _C) & 255
    ks.append(s)

key = bytes(a ^ b for a, b in zip(base64.b64decode(_BLOB), ks)).decode()
print(key)
```

Результат: `GIS{r3v_lcg_x0r_k3yg3n_unp4ck}`

В папке задания это оформлено в `solve.py`; он же скармливает ключ настоящему
бинарнику и проверяет, что тот ответил `License valid`:

```bash
python3 solve.py
```

Фактический вывод:

```
key    = GIS{r3v_lcg_x0r_k3yg3n_unp4ck}
len    = 30 (требуется 30 )
chk    = 54 (требуется 54 )
verify = True
--- вывод files/geotoolkit-pro ---
====================================================
  GeoToolkit Pro  (TRIAL)         build 4.2.0
  (c) GeoInfoSystems. Unauthorized use prohibited.
====================================================
Enter license key: [+] License valid. Welcome back!
[+] All modules unlocked.
--- конец вывода ---
binary accepted = True
```

Дополнительно `verify.py` распаковывает архив во временную папку и сравнивает
константы из `main.pyc` с константами `solve.py`:

```bash
python3 verify.py
```

```
binary           = geotoolkit-pro (7463776 байт)
_BLOB в сыром ELF = False (ожидается False: PYZ сжат)
PyInstaller      = True
...
_SEED  = 155                                                        match=True
_A     = 77                                                         match=True
_C     = 47                                                         match=True
_CHK   = 54                                                         match=True
_LEN   = 30                                                         match=True
_BLOB  = iWwDRFBasnzajh8Y8oEe9PWG2SjBl0tG6A38NDE8                     match=True
все константы совпали = True
```

`_BLOB в сыром ELF = False` — это нормально: строка лежит не в открытом виде в
ELF, а внутри сжатого PYZ-архива, поэтому её видно только после распаковки.

## Подводные камни

- **`strings` не показывает `_BLOB`.** PyInstaller сжимает Python-модули в PYZ,
  поэтому искать константы в сыром ELF бесполезно — нужна распаковка.
- **Версия Python.** `main.pyc` собран CPython 3.12; `marshal`/`dis` из другой
  версии его не загрузят. Используй `xdis` (он понимает разные версии).
- **`import struct` падает с `bad magic number`.** Если запустить Python прямо
  из `geotoolkit-pro_extracted/`, локальный `struct.pyc` перекроет стандартный
  модуль. Запускай разбор из другой директории.
- **API `xdis`.** В xdis 6.3.0 `load_module()` возвращает 8 значений, а не 7;
  код `version, timestamp, magic, co = load_module(path)` упадёт с
  `ValueError: too many values to unpack`. Бери срез `[:4]`.
- **Проверка длины и суммы.** Даже правильный по смыслу ключ не пройдёт, если
  не совпадут `len == 30` и `sum(bytes) & 255 == 54`. В нашем ключе оба условия
  выполняются автоматически, потому что он и есть `_unlock()`.
- **Onefile при запуске распаковывается в `/tmp`.** Это нормально; сам
  `files/geotoolkit-pro` при проверке не изменяется.

## Локальная проверка

Точная команда и фактический результат:

```bash
cd challenges/gis-01-geotoolkit-pro
python3 solve.py
```

```
key    = GIS{r3v_lcg_x0r_k3yg3n_unp4ck}
len    = 30 (требуется 30 )
chk    = 54 (требуется 54 )
verify = True
--- вывод files/geotoolkit-pro ---
...
Enter license key: [+] License valid. Welcome back!
[+] All modules unlocked.
--- конец вывода ---
binary accepted = True
```

Ручная проверка одной командой:

```bash
printf 'GIS{r3v_lcg_x0r_k3yg3n_unp4ck}\n' | ./files/geotoolkit-pro
```
