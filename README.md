# CTF-тренажёр

Сборник CTF-заданий, которые можно решать офлайн: rev, crypto, pwn, forensic, misc.
У каждого задания есть условие без спойлеров, файлы, райтап и флаг.
Заданий: **27**.

---

## Быстрый старт

Веб-интерфейс (рекомендуется) — только Python 3.10+, ничего ставить не нужно.

Linux / macOS:

```bash
./web.sh              # откроет http://127.0.0.1:8765
./web.sh --port 9000  # другой порт
./web.sh --no-open    # не открывать браузер
```

Windows (cmd или PowerShell, из папки тренажёра):

```bat
web.bat
web.bat --port 9000
web.bat --no-open
```

Можно и напрямую: `python web\server.py`. Если Python не найден, установи
3.10+ с [python.org](https://www.python.org/downloads/) и включи
«Add python.exe to PATH». Сервер слушает только `127.0.0.1`, поэтому
разрешать ему доступ в сеть не нужно.

В браузере: список заданий с поиском и фильтрами, условие без спойлеров,
скачивание файлов, ввод и проверка флага, прогресс (сохраняется в
`web/progress.json`), кнопка локальной проверки и райтап под замком «спойлер».

Консольные команды (кросс-платформенно):

```bash
python verify.py                              # пересчитать флаги из файлов
python verify.py gis-06-egresswatch           # одно задание
```

Linux / macOS дополнительно:

```bash
./check.sh                                    # список заданий
./check.sh gis-01-geotoolkit-pro 'GIS{...}'   # проверить ответ по заданию
./check.sh 'GIS{...}'                         # какой задаче соответствует флаг
./verify.sh                                   # то же, что python verify.py
./audit.sh                                    # проверить, что в task.md нет флагов
```

Каждое задание — отдельная папка:

```
challenges/<id>/
├── task.md      условие (БЕЗ флага и без разбора) — читать первым
├── files/       файлы задания
├── guide.md     полный райтап + флаг (СПОЙЛЕР)
├── flag.txt     флаг (СПОЙЛЕР)
└── solve.py     готовый решатель, если он есть (СПОЙЛЕР)
```

> ⚠️ **Спойлеры.** `task.md` и `files/` безопасны. Не открывай `guide.md`,
> `flag.txt` и `solve.py`, пока не решишь сам. Исключение — `files/flag.txt`
> у `gis-03-satnet` и `cyberolymp-02-far-side`: этот файл нужен, чтобы сервис
> отдавал флаг.

---

## Каталог заданий

| ID | Название | Событие | Категория | Баллы |
|---|---|---|---|---|
| [`gis-01-geotoolkit-pro`](challenges/gis-01-geotoolkit-pro/) | GeoToolkit Pro | GIS CTF | rev | 100 |
| [`gis-02-nulllicense`](challenges/gis-02-nulllicense/) | NullLicense | GIS CTF | rev | 200 |
| [`gis-03-satnet`](challenges/gis-03-satnet/) | SatNet | GIS CTF | rev/crypto | 300 |
| [`gis-04-ledgervault`](challenges/gis-04-ledgervault/) | LedgerVault | GIS CTF | crypto | 100 |
| [`gis-05-quickcrypt`](challenges/gis-05-quickcrypt/) | QuickCrypt | GIS CTF | crypto | 100 |
| [`gis-06-egresswatch`](challenges/gis-06-egresswatch/) | EgressWatch | GIS CTF | forensic | 100 |
| [`gis-07-insider-trace`](challenges/gis-07-insider-trace/) | Insider Trace | GIS CTF | forensic | 100 |
| [`gis-08-keylog`](challenges/gis-08-keylog/) | Keylog | GIS CTF | forensic | 200 |
| [`gis-09-radio-transmission`](challenges/gis-09-radio-transmission/) | Перехват: радиопередача | GIS CTF | forensic | 100 |
| [`cyberolymp-01-secret-vault`](challenges/cyberolymp-01-secret-vault/) | Secret Vault | OlympPSUTI CTF | reverse | 500 |
| [`cyberolymp-02-far-side`](challenges/cyberolymp-02-far-side/) | Far Side | OlympPSUTI CTF | pwn | 500 |
| [`cyberolymp-03-http-att4ck`](challenges/cyberolymp-03-http-att4ck/) | HTTP ATT4CK | OlympPSUTI CTF | forensic | 500 |
| [`olymp-04-portal-db`](challenges/olymp-04-portal-db/) | Квест с базами данных | OlympPSUTI CTF | db/forensics | 100 |
| [`liga-01-code-locker`](challenges/liga-01-code-locker/) | Кодовый замок | CTF Liga | reverse | 864 |
| [`egore-01-caesar`](challenges/egore-01-caesar/) | Смена караула | E-Gore CTF | crypto | 100 |
| [`egore-02-vigenere`](challenges/egore-02-vigenere/) | Три ключа | E-Gore CTF | crypto | 200 |
| [`egore-03-des`](challenges/egore-03-des/) | Укороченный DES | E-Gore CTF | crypto | 300 |
| [`egore-04-aes-ecb`](challenges/egore-04-aes-ecb/) | Близнецы | E-Gore CTF | crypto | 150 |
| [`egore-05-rsa-fermat`](challenges/egore-05-rsa-fermat/) | Ведомость, которую лучше не видеть | E-Gore CTF | crypto | 200 |
| [`solar-01-lockpick`](challenges/solar-01-lockpick/) | Локик / Lockpick | SolarCTF 2026 | reverse / hardware | 100 |
| [`solar-02-zero-report`](challenges/solar-02-zero-report/) | Нулевой отчёт / Zero Report | SolarCTF 2026 | crypto | 300 |
| [`solar-03-pbx-sabotage`](challenges/solar-03-pbx-sabotage/) | PBX-саботаж | SolarCTF 2026 | forensic | 500 |
| [`solar-04-shell-breach`](challenges/solar-04-shell-breach/) | Ракушка Breach | SolarCTF 2026 | forensic | 400 |
| [`solar-05-neuropet`](challenges/solar-05-neuropet/) | Нейропитомец | SolarCTF 2026 | reverse | 500 |
| [`solar-06-ventilator303`](challenges/solar-06-ventilator303/) | Вентилятор303 | SolarCTF 2026 | misc | 400 |
| [`solar-07-last-case`](challenges/solar-07-last-case/) | Последнее дело | SolarCTF 2026 | misc / reverse | 600 |
| [`solar-09-forens2`](challenges/solar-09-forens2/) | Все легче чем кажется | SolarCTF 2026 | forensic | 500 |

---

## Что нужно для запуска

Обязательно: Python 3.10+.
Для `verify.sh`, `check.sh` и `audit.sh` на Linux/macOS нужен ещё `bash`;
веб-интерфейс и `verify.py` работают без него, в том числе на Windows.

Опционально, по заданиям:

| Инструмент | Для чего |
|---|---|
| `pycryptodome` (`Crypto`) | gis-04, gis-05 |
| `gmpy2` | gis-04 (Ферма), gis-05 (точный кубический корень) |
| `tshark` | gis-08, solar-03 |
| `unshare` (util-linux) | solar-09 (изоляция PID для запуска антиотладочного бинарника) |
| `sqlite3` | gis-07 |
| `wine` | liga-01 (`locker.exe`) |
| `docker` | cyberolymp-02 (jail) |
| `ghidra` | gis-02, solar-05, solar-09 |
| numpy/scipy | solar-06 (по желанию) |

`verify.py` честно помечает задание пропущенным, если на машине нет нужного
инструмента (например, `wine` или `tshark`) или задание требует Linux-бинарник
(`gis-01`, `gis-02`, `gis-03`, `solar-09`). На Windows поэтому проверяются все
задания, кроме этих четырёх и тех, для которых не установлены зависимости.

## Как добавить новое задание

1. Создай `challenges/<id>/files/`, положи файлы задания.
2. Напиши `task.md` по шаблону соседних (без флага!) и `flag.txt` с флагом.
3. Добавь запись в `challenges.json` (`id`, `title`, `event`, `category`, `points`, `flag`, `files`).
4. Если можешь — добавь `solve.py` в папку задания: его подхватят
   `verify.py` и веб-интерфейс.
5. `python verify.py` и `./audit.sh` должны остаться зелёными.
