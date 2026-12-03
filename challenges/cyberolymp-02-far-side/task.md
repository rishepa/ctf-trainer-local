# Far Side

## Условие

Говорят, с обратной стороны Луны некоторые сигналы доходят странно. Стоит проверить.

```
136.234.71.172 1337
```

Формат флага: `OlympPSUTI{}`.

Проверяется вручную. В специальное поле нужно вбить описание хода решения или ссылку на него, если места не хватает.

## Файлы

- `files/farside` — ELF 64-bit LSB PIE, x86-64, dynamically linked, **with debug_info, not stripped**. Включены PIE, NX и full RELRO; stack canary отсутствует.
- `files/Dockerfile` — конфигурация `pwn.red/jail`: бинарник запускается как `/app/run`, флаг в джейле лежит в `/flag`.
- `files/flag.txt` — файл, который Dockerfile кладёт в `/srv/flag`; нужен, чтобы локальный экземпляр сервиса отдавал настоящий флаг.

## Как тренироваться локально

Оригинальный адрес `136.234.71.172:1337` относится к прошедшему событию и может быть уже недоступен. Локально сервис удобно поднимать так:

```bash
cd challenges/cyberolymp-02-far-side

# вариант 1: сразу запустить бинарник в контейнере с той же libc (Ubuntu 24.04)
docker run --rm -i -v "$PWD/files:/app:ro" \
  ubuntu@sha256:84e77dee7d1bc93fb029a45e3c6cb9d8aa4831ccfcc7103d36e876938d28895b \
  /app/farside

# вариант 2: собрать полный jail по Dockerfile
docker build -t farside-local files/
docker run --rm -i farside-local
```

Для `docker build` нужен интернет: базовый образ `pwn.red/jail` и зафиксированный по digest `ubuntu@sha256:...` тянутся из registry. После первого скачивания всё работает офлайн.

Инструменты: `checksec`/`readelf`, `gdb` (в бинарнике есть DWARF), `objdump`, Python + `pwntools`.

---
⚠️ **Спойлеры:** флаг лежит в `flag.txt`, полный разбор — в `guide.md`.
