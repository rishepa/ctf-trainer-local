# Все легче чем кажется — райтап

**Флаг:** `SOLARCTF{NGC_n3v3r_sl33ps_0nl1n3}`

## Что за задача
Форензика по UAC-коллекции с Linux-веб-сервера: нужно найти вредонос, который атакующие оставили после эксплуатации WordPress, и вытащить из него флаг.

## Решение по шагам

1. **Распаковать коллекцию и осмотреть логи.**
   ```bash
   tar xzf uac-webtestinc-linux-20261014085246.tar.gz
   grep -rE 'upload|portal-data|wp2shell|cute_cat' extracted/uac.log | head
   ```
   В логах видна атака через WordPress: загрузка `cute_cat_test.jpg` через
   `wp-content/plugins/portal-data/upload-handler.php`, затем `wp2shell` и установка `p7zip`.

2. **Найти подменённый бинарник.** Атакующий заменил `/usr/sbin/sshd`.
   В коллекции он сохранился как recovered exe процесса PID 18400:
   ```
   live_response/process/proc/18400/recovered_exe
   ```
   Это ELF x86-64 на Rust (~3.9 МБ), слушал TCP 41095.

3. **Разобрать бинарник.** При запуске он просит `> ACCESS:`.
   В коде жёстко зашит токен доступа:
   ```
   ergePAsdf^#$&!SSUAH*S
   ```
   (`strings` по бинарнику или xref на строку `ACCESS:`.)

4. **Отправить токен.** Вместо `access denied -> fallback` программа печатает флаг:
   ```bash
   ./recovered_exe
   > ACCESS: ergePAsdf^#$&!SSUAH*S
   SOLARCTF{NGC_n3v3r_sl33ps_0nl1n3}
   ```

## Подводные камни
- В коллекции много штатных бинарников (`hash_executables`, `system/`) — не путать их с `recovered_exe` из live response.
- Подменённый `sshd` может не совпадать по хешу с эталонным — на это и стоит опираться при поиске.
- Флаг появляется только после верного токена; строки флага в бинарнике нет (он собирается/расшифровывается в рантайме).

## Локальная проверка
```bash
find extracted/live_response/process/proc/18400 -name recovered_exe -exec file {} \;
printf 'ergePAsdf^#$&!SSUAH*S\n' | ./recovered_exe | grep SOLARCTF
```

## Проверка

```bash
cd challenges/solar-09-forens2
python3 solve.py
```

Скрипт достаёт `recovered_exe` из tar, статически собирает токен и запускает бинарник в изолированном PID/mount namespace.
