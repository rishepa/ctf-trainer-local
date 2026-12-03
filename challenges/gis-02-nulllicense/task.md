# NullLicense

## Условие
NullLicense проверяет лицензионные ключи собственным «движком», спрятанным в программе. Восстановить валидный ключ. Вложение — `nulllicense` (Linux x86-64, stripped).

## Файлы
- `files/nulllicense` — ELF 64-bit PIE x86-64, stripped; читает license key из stdin и печатает результат проверки.

## Как тренироваться локально
Всё офлайн, сеть не нужна:

```bash
cd challenges/gis-02-nulllicense
./files/nulllicense
# ввести кандидата; успех — сообщение "License accepted"
```

Полезные инструменты: `file`, `strings`, `objdump -d`, `gdb`, `radare2`/`rizin`, Python. Обрати внимание на необычную логику проверки внутри бинарника.

---
⚠️ **Спойлеры:** флаг лежит в `flag.txt`, полный разбор — в `guide.md`. Не открывай, пока не решишь сам.
