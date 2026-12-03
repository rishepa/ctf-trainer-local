# LedgerVault

## Условие
LedgerVault хранит секрет зашифрованным AES-256-CBC; AES-ключ обёрнут RSA. Даны `keygen.py` (фрагмент) и `params.txt` (`e`, `n`, `c`, `blob`).

## Файлы
- `files/keygen.py` — фрагмент кода: как секрет шифруется и как генерируется RSA-пара.
- `files/params.txt` — публичный ключ сервиса (`e`, `n`), RSA-обёртка (`c`) и AES-шифртекст (`blob`).

## Как тренироваться локально
Всё офлайн, сеть не нужна. Нужны Python 3, `gmpy2` и `pycryptodome`:

```bash
cd challenges/gis-04-ledgervault
python3 -c "import gmpy2, Crypto; print('deps ok')"
```

Изучи `keygen.py` и `params.txt`: важно, **как именно** генерируется RSA-пара.

---
⚠️ **Спойлеры:** флаг лежит в `flag.txt`, полный разбор — в `guide.md`. Не открывай, пока не решишь сам.
