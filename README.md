# CTF-тренажёр

Сборник CTF-заданий, которые можно решать офлайн: rev, crypto, pwn, forensic, misc.
У каждого задания есть условие без спойлеров, файлы, райтап и флаг.
Заданий: **25**.

---

## Быстрый старт

Веб-интерфейс (рекомендуется) — только Python, ничего ставить не нужно.
Запускается из каталога тренажёра:

```bash
./web.sh              # откроет http://127.0.0.1:8765
./web.sh --port 9000  # другой порт
./web.sh --no-open    # не открывать браузер
```

В браузере: список заданий с поиском и фильтрами, условие без спойлеров,
скачивание файлов, ввод и проверка флага, прогресс (сохраняется в
`web/progress.json`), кнопка `verify.sh` и райтап под замком «спойлер».

Консольные команды:

```bash
./check.sh                                    # список заданий
./check.sh gis-01-geotoolkit-pro 'GIS{...}'   # проверить ответ по заданию
./check.sh 'GIS{...}'                         # какой задаче соответствует флаг
./verify.sh                                   # пересчитать флаги из файлов (что возможно)
./verify.sh gis-06-egresswatch                # одно задание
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

| ID | Название | Событие | Категория | Баллы | Проверка |
|---|---|---|---|---|---|
| [`gis-01-geotoolkit-pro`](challenges/gis-01-geotoolkit-pro/) | GeoToolkit Pro | GIS CTF | rev | 100 | проверено |
| [`gis-02-nulllicense`](challenges/gis-02-nulllicense/) | NullLicense | GIS CTF | rev | 200 | проверено |
| [`gis-03-satnet`](challenges/gis-03-satnet/) | SatNet | GIS CTF | rev/crypto | 300 | проверено |
| [`gis-04-ledgervault`](challenges/gis-04-ledgervault/) | LedgerVault | GIS CTF | crypto | 100 | проверено |
| [`gis-05-quickcrypt`](challenges/gis-05-quickcrypt/) | QuickCrypt | GIS CTF | crypto | 100 | проверено |
| [`gis-06-egresswatch`](challenges/gis-06-egresswatch/) | EgressWatch | GIS CTF | forensic | 100 | проверено |
| [`gis-07-insider-trace`](challenges/gis-07-insider-trace/) | Insider Trace | GIS CTF | forensic | 100 | проверено |
| [`gis-08-keylog`](challenges/gis-08-keylog/) | Keylog | GIS CTF | forensic | 200 | проверено |
| [`gis-09-radio-transmission`](challenges/gis-09-radio-transmission/) | Перехват: радиопередача | GIS CTF | forensic | 100 | проверено |
| [`cyberolymp-01-secret-vault`](challenges/cyberolymp-01-secret-vault/) | Secret Vault | CyberOlymp (OlympPSUTI) | reverse | 500 | проверено |
| [`cyberolymp-02-far-side`](challenges/cyberolymp-02-far-side/) | Far Side | CyberOlymp (OlympPSUTI) | pwn | 500 | проверено |
| [`cyberolymp-03-http-att4ck`](challenges/cyberolymp-03-http-att4ck/) | HTTP ATT4CK | CyberOlymp (OlympPSUTI) | forensic | 500 | проверено |
| [`liga-01-code-locker`](challenges/liga-01-code-locker/) | Кодовый замок | CTF Liga | reverse | 864 | проверено |
| [`egore-01-caesar`](challenges/egore-01-caesar/) | Смена караула | E-Gore CTF | crypto | 100 | проверено |
| [`egore-02-vigenere`](challenges/egore-02-vigenere/) | Три ключа | E-Gore CTF | crypto | 200 | проверено |
| [`egore-03-des`](challenges/egore-03-des/) | Укороченный DES | E-Gore CTF | crypto | 300 | проверено |
| [`egore-04-aes-ecb`](challenges/egore-04-aes-ecb/) | Близнецы | E-Gore CTF | crypto | 150 | проверено |
| [`solar-01-lockpick`](challenges/solar-01-lockpick/) | Локик / Lockpick | SolarCTF 2026 | reverse / hardware | 100 | проверено |
| [`solar-02-zero-report`](challenges/solar-02-zero-report/) | Нулевой отчёт / Zero Report | SolarCTF 2026 | crypto | — | проверено |
| [`solar-03-pbx-sabotage`](challenges/solar-03-pbx-sabotage/) | PBX-саботаж | SolarCTF 2026 | forensic | — | проверено |
| [`solar-04-shell-breach`](challenges/solar-04-shell-breach/) | Ракушка Breach | SolarCTF 2026 | forensic | — | проверено |
| [`solar-05-neuropet`](challenges/solar-05-neuropet/) | Нейропитомец | SolarCTF 2026 | reverse | — | проверено |
| [`solar-06-ventilator303`](challenges/solar-06-ventilator303/) | Вентилятор303 | SolarCTF 2026 | misc | — | проверено |
| [`solar-07-last-case`](challenges/solar-07-last-case/) | Последнее дело | SolarCTF 2026 | misc / reverse | — | проверено (кадр/CRC) |
| [`solar-09-forens2`](challenges/solar-09-forens2/) | Все легче чем кажется | SolarCTF 2026 | forensic | — | проверено |

«Проверено» = флаг воспроизведён запуском/пересчётом из файлов задания командой `./verify.sh`.
Для `solar-07-last-case` проверка идёт на уровне распаковки S4R2 и CRC-кадра: полный пересчёт PDF-наблюдений и Haskell/VM требует отсутствующего в архиве пакета решения.

---

## Что нужно для запуска

Обязательно: `python3` (3.10+), `bash`.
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

---

## Что не вошло и почему

- **gis-resetd-oraclebank-rollcipher-satnet-remote** — удалённые nc-сервисы без локальных файлов (ResetD, OracleBank, RollCipher); флаг зависит от живой платформы
- **gis-web-задания** — web-задания на удалённой платформе: GlobalView, NetOps, UniPortal, AutoParts, HelpDesk, BillForge, TokenForge SSO, MemoryLeak, SecureLogin, AcmeCorp IntraNet
- **gis-stackforge** — pwn/VM без локального вложения: только удалённый сервис
- **cyberolymp-nethunt** — не решён: флаг в дампе не найден (получены 6 пунктов из 7)
- **cyberolymp-edgegate-keyring-fortuna** — web-задания на удалённом хосте
- **liga-baby** — не решён: разбор Baby.exe (28 MB GUI PE, BAP31-контейнер) не доведён до флага
- **duck/*** — не входит в тренажёр
- **hackctf/*, HackCTF-Practice/*** — не входит в тренажёр
- **bb/*** — багбаунти: удалённые цели, к локальному CTF-тренажёру не относится
- **fsp/*, knight/*, kasp/*, cyberolymp_finals/*** — нет исходных материалов и настоящих флагов (в файлах только заглушки KNRTUCTF{test}, SAS{test_flag})
- **solar-web (Vintage Bank, Коммуналки, Шах и мат, Стекадемия)** — web-задания на удалённых хостах
- **solar-osint (Out of frame, Новый телефон)** — OSINT: нужен интернет и живой поиск
- **solar-Пустота** — райтап есть, но вложения memory.zip нет в комплекте
- **solar-Пропавший архив (lastcrypto)** — нет файлов задания; флаг известен, но тренировать не на чем
- **solar-dejaheap (Куча дежавю)** — есть бинарник dejaheap_v10, но флаг не был получен

---

## Как добавить новое задание

1. Создай `challenges/<id>/files/`, положи файлы задания.
2. Напиши `task.md` по шаблону соседних (без флага!) и `flag.txt` с флагом.
3. Добавь запись в `challenges.json` (`id`, `title`, `event`, `category`, `points`, `flag`, `files`).
4. Если можешь — добавь автопроверку в `verify.sh` (кейс по `id`) или `solve.py` в папку задания.
5. `./check.sh` и `./verify.sh` должны остаться зелёными.
