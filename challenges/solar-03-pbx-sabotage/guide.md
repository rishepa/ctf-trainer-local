# PBX «Солярис-3» — разбор ночного дампа

**Флаг:** `SOLARCTF{v0ip_c4ll_1nt3rc3pt3d}`

**Исходные данные:** `pbx_capture.pcapng` (19 МБ, 61 045 пакетов, 2026-03-14 05:00:15 — 05:22:35, 1340 с).

**Легенда:** подрядчик дозвонился на сервисный добавочный, передал код активации скрытой функции синхронизации, затем слил бэкап конфигурации. Нужно восстановить, что именно он забрал.

---

## 0. TL;DR цепочки

1. Три звонка с внешнего транка `svc-trunk@198.51.100.66` на добавочный **108**.
2. Код активации передан **двумя разными DTMF-каналами**: RFC2833 (`telephone-event`) и **тонами внутри аудио G.711**. В третьем звонке каналы чередуются группами по 4 цифры.
3. Три фрагмента кода (32 + 34 + 34 символа) сшиваются **по 2-символьному перехлёсту** в один 96-символьный ключ.
4. Бэкап слит с рабочей станции `10.20.30.77` **тремя транспортами сразу**: TFTP + HTTP POST + SMTP-вложение.
5. Склейка трёх чанков даёт контейнер `SOLPBK01`: PBKDF2-HMAC-SHA256(96-символьный код, salt, 60000) → AES-256-CTR.
6. Внутри — полный конфиг АТС с флагом.

---

## 1. Разведка

```bash
capinfos pbx_capture.pcapng
tshark -r pbx_capture.pcapng -q -z io,phs
```

```
sip     120 | rtp  57492 (rtpevent 365) | tftp 4 | dns 72 | ntp 12 | mdns 24
http     28 | tls   2574 | smtp 16 (imf 1) | icmp 16 | arp 6
```

Карта сети:

| Хост | Роль |
|---|---|
| `10.20.30.5` | АТС (SIP `pbx.corp`, Server: `Asterisk PBX 20.5.2`) |
| `10.20.30.101…116` | SIP-телефоны (101, 102, 103, 105, 108, 112, 115, 116) |
| `10.20.30.77` | рабочая станция `ws.corp` — источник эксфильтрации |
| `198.51.100.66` | внешний транк `svc-trunk` + `mail.att-node.net` + upload-сервер |
| `93.184.216.34`, `151.101.1.69` | фоновый шум (HTTP-страницы, TLS, «прошивка») |

```bash
tshark -r pbx_capture.pcapng -Y sip -T fields -e frame.time_relative \
  -e ip.src -e ip.dst -e sip.Method -e sip.r-uri -e sip.from.user -e sip.to.user
```

Три входящих звонка с `198.51.100.66` на `sip:108@pbx.corp` — t≈180, 453, 650 с.
SDP: `m=audio … RTP/AVP 8 101`, `a=rtpmap:101 telephone-event/8000`.
Никаких кастомных SIP-заголовков, авторизации на транке нет.

---

## 2. Первый слой DTMF — RFC2833

```bash
tshark -r pbx_capture.pcapng -Y rtpevent -T fields -e frame.time_relative \
  -e rtp.ssrc -e rtpevent.event_id -e rtp.timestamp > dtmf.txt
```

Дедупликация событий по `rtp.timestamp` (каждая цифра = 3–4 пакета с одинаковой меткой):

```python
MAP = {10:'*', 11:'#', 12:'A', 13:'B', 14:'C', 15:'D'}   # раскладка DTMF
```

| SSRC | Звонок | Цифры |
|---|---|---|
| `0x1a46440f` | 1 (180–222 с) | `98B599B2CD56AC546B3CAD516DA618BA` (32) |
| `0x2ab0a429` | 105→101 (225 с) | `105` — обманка |
| `0x6c606b40` | 3 (650–692 с) | `899C90A0437BC9560C` (18) |

Во втором звонке (453–495 с) RFC2833 **нет вообще**.

Два наблюдения, которые задают направление:

* алфавит кодов — ровно `0123456789ABCD` (события 10/11, т.е. `*` и `#`, не встречаются ни разу) — значит, генератор брал 14-символьный «телефонный» алфавит;
* в третьем звонке цифры идут группами по 4 с паузой 1.78 с между группами, хотя внутри группы шаг ровно 0.58 с. **В паузах что-то происходит.**

Перебор PBKDF2/AES со всеми вариантами этих кодов ничего не даёт — значит, код неполный.

---

## 3. Второй слой DTMF — тоны внутри аудио

Ключевая находка. Считаем статистику полезной нагрузки RTP по каждому потоку:

```bash
tshark -r pbx_capture.pcapng -Y "rtp.p_type==8" -T fields -e rtp.ssrc -e rtp.payload > rtpall.txt
```

```python
# количество уникальных байт на поток
```

```
0x68a9a552  distinct 186   <-- реальный сигнал
0x35f06dd9  distinct 186
0x6c606b40  distinct 186
0x7f659fca  distinct 186
0x43c866e7  distinct 186
0x4361cc66  distinct 186
...остальные 30 потоков: distinct 12   <-- синтетический шум (A-law ±5)
```

Шестёрка «настоящих» потоков — это три пары разговоров: звонок 2 (453 с), звонок 3 (650 с) и внутренний 115→116 (855 с). Декодируем A-law в PCM и прогоняем алгоритм Гёрцеля по восьми частотам DTMF:

```python
def alaw2lin(a):
    a ^= 0x55; t = (a & 0x0f) << 4; seg = (a & 0x70) >> 4
    if   seg == 0: t += 8
    elif seg == 1: t += 0x108
    else:          t = (t + 0x108) << (seg - 1)
    return t if (a & 0x80) else -t

LOW  = [697, 770, 852, 941]
HIGH = [1209, 1336, 1477, 1633]
KEYS = [['1','2','3','A'], ['4','5','6','B'], ['7','8','9','C'], ['*','0','#','D']]
```

Сегментация по RMS (тон 0.2 с, пауза 0.1 с), отношение энергии победителя к второму месту — **377×+**, т.е. декод однозначный:

| Поток | Звонок | Тоны |
|---|---|---|
| `0x68a9a552` / `0x35f06dd9` | 2 (453 с) | `BA566CBC4A0D591732CD5AB9794C381A89` (34) |
| `0x6c606b40` / `0x7f659fca` | 3 (650 с) | `016AA331C9509C38` (16) |
| `0x43c866e7` / `0x4361cc66` | 115→116 (855 с) | `8BA4D3928882` (12) — обманка, уже после эксфильтрации |

---

## 4. Склейка третьего звонка

Переводим тоны в абсолютное время (сопоставляя индекс сэмпла с `frame.time_relative` его RTP-пакета) и сортируем вместе с RFC2833-событиями того же потока:

```
654.25 8  rfc2833     660.11 A  inband      665.39 9  rfc2833
654.83 9  rfc2833     660.41 3  inband      665.97 5  rfc2833
655.41 9  rfc2833     660.71 3  inband      666.55 6  rfc2833
655.99 C  rfc2833     661.01 1  inband      667.15 9  inband
656.59 0  inband      661.29 4  rfc2833     667.45 C  inband
656.89 1  inband      661.87 3  rfc2833     667.75 3  inband
657.19 6  inband      662.45 7  rfc2833     668.05 8  inband
657.49 A  inband      663.03 B  rfc2833     668.33 0  rfc2833
657.77 9  rfc2833     663.63 C  inband      668.91 C  rfc2833
658.35 0  rfc2833     663.93 9  inband
658.93 A  rfc2833     664.23 5  inband
659.51 0  rfc2833     664.53 0  inband
```

Идеальное чередование **4 цифры RFC2833 / 4 тона in-band**. Паузы 1.78 с в RFC2833 — это ровно окна, в которые уходили тоны.

```
899C 016A 90A0 A331 437B C950 C956 9C38 0C   →  899C016A90A0A331437BC950C9569C380C  (34)
```

---

## 5. Сборка полного кода

Три фрагмента: 32 + 34 + 34. Лишние «хвосты» объясняются перехлёстом — каждый следующий звонок повторяет 2 последних символа предыдущего:

```
звонок 1: 98B599B2CD56AC546B3CAD516DA618[BA]
звонок 2:                              [BA]566CBC4A0D591732CD5AB9794C381A[89]
звонок 3:                                                                [89]9C016A90A0A331437BC950C9569C380C
```

```python
FULL = R1 + C2[2:] + M3[2:]
# 98B599B2CD56AC546B3CAD516DA618BA566CBC4A0D591732CD5AB9794C381A899C016A90A0A331437BC950C9569C380C
# 96 символов
```

---

## 6. Эксфильтрация — три канала одновременно

Сразу после третьего звонка (BYE в 692.65 с) рабочая станция `10.20.30.77` начинает выгрузку на `198.51.100.66`:

| t, с | Транспорт | Объект | Размер |
|---|---|---|---|
| ~717 | TFTP WRQ, octet | `pbx_backup.part1` (2 блока: 512 + 129) | 641 Б |
| ~790 | HTTP `POST /u/upload.php`, `multipart/form-data`, UA `curl/8.7.1` | `pbx_backup.part2` | 641 Б |
| ~830 | SMTP `svc@pbx.corp` → `node.sync@mail.att-node.net`, тема `[sync] node report` | base64-вложение `node_report.dat` | 640 Б |

```bash
tshark -r pbx_capture.pcapng -Y "udp.srcport==51937" -T fields -e data.data   # TFTP
tshark -r pbx_capture.pcapng -q -z follow,tcp,raw,8                            # HTTP POST
tshark -r pbx_capture.pcapng -q -z follow,tcp,raw,10                           # SMTP
```

Каждая часть начинается с собственного заголовка:

```
"SOLPBKCH" | idx(1) | total(1)=3 | len(LE32) | crc32(LE32)   = 18 байт
```

CRC всех трёх чанков сходятся (`zlib.crc32`, little-endian). Склейка по `idx` → **1868 байт**.

---

## 7. Формат контейнера

```
offset  size  поле
0       8     "SOLPBK01"
8       1     version = 2
9       4     PBKDF2 iterations = 60000      (LE32)
13      16    salt = e2747bc64c9ca2a9cc41e90c4db311bf
29      16    iv   = 5102a27ebab521b46f308bbc914c7195
45      4     ciphertext length = 1811       (LE32)
49      4     reserved = 00000000
53      4     crc32(plaintext) = 9e34e966    (LE32)
57      1811  ciphertext
```

Длина 1811 (не кратна 16) → потоковый режим. Схема подтверждается самим конфигом: `kdf = pbkdf2-hmac-sha256`, `cipher = aes-256-ctr`.

> Подводный камень: контейнер одинаково хорошо «читается» и при раскладке `… len | reserved | ct(1811) | crc`, и при `… len | reserved | crc | ct(1811)` — обе дают ct = 1811. Верна вторая. Проще всего перебрать оба варианта.

---

## 8. Расшифровка

```python
import hashlib, struct, zlib
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

d = open('pbx_backup.solpbk','rb').read()
iters = struct.unpack('<I', d[9:13])[0]
salt, iv = d[13:29], d[29:45]
crc = struct.unpack('<I', d[53:57])[0]
ct  = d[57:]

PW = ('98B599B2CD56AC546B3CAD516DA618BA'
      '566CBC4A0D591732CD5AB9794C381A'
      '899C016A90A0A331437BC950C9569C380C')

key = hashlib.pbkdf2_hmac('sha256', PW.encode(), salt, iters, 32)
pt  = Cipher(algorithms.AES(key), modes.CTR(iv)).decryptor().update(ct)

assert zlib.crc32(pt) & 0xffffffff == crc     # 9e34e966 — сходится
open('pbx_backup.conf','wb').write(pt)
```

---

## 9. Добыча — `pbx_backup.conf` (1811 байт)

```ini
; pbx_backup v2 — полная конфигурация АТС 'Солярис-3 Compact'
; выгрузка ночного бэкапа; восстанавливать только через сервисное меню

[system]
node_name = pbx-main-01
pbx_model = Solaris-3 Compact
fw_version = 4.18.7
ntp_server = 10.20.30.1
syslog = 10.20.30.5:514
admin_timeout = 15

[backup-v1]
; УСТАРЕВШАЯ СЕКЦИЯ: не используется с fw 4.12, оставлена для совместимости.
legacy_trunk = mgcp://10.20.30.250
legacy_admin_pass_md5 = 5f4dcc3b5aa765d61d8327deb882cf99
deprecated_feature = disa-legacy
migration_note = см. секцию [backup-v2]

[sip-trunks]
trunk1 = sip:sbc-external.corp:5060 ; внешний транк, кодек PCMA
trunk2 = sip:backup-sbc-2.corp:5060
trunk1_dtmf_relay = rfc4733
trunk1_clir = off

[ivr]
greeting = welcome_2026.wav
timeout = 8
max_retries = 3

[phones]
101 = 10.20.30.101 ; опенспейс
102 = 10.20.30.102
103 = 10.20.30.103 ; бухгалтерия
105 = 10.20.30.105 ; рецепция
108 = 10.20.30.108 ; 801 сервисный (ночная смена)
112 = 10.20.30.112 ; склад
115 = 10.20.30.115 ; переговорная-1
116 = 10.20.30.116 ; переговорная-2

[services]
tftp = enabled
remote_config_sync = enabled ; требует кода активации (DTMF на 801)
nightly_backup = 02:00

[backup-v2]
; актуальная секция восстановления (формат v2)
created = 2026-03-14T02:58:41Z
profile = full-nightly
kdf = pbkdf2-hmac-sha256
cipher = aes-256-ctr
secret_code = SOLARCTF{v0ip_c4ll_1nt3rc3pt3d}
```

`legacy_admin_pass_md5 = 5f4dcc3b5aa765d61d8327deb882cf99` — это MD5 от `password` (секция помечена как устаревшая, но пароль живой — отдельная находка для отчёта).

---

## 10. Обманки

* 12 HTTP-страниц `portal.example.com/page/N` — случайный hex;
* `GET /fw/solaris3-4.18.7.bin` (900 000 Б) — равномерный шум, энтропия 7.98 по всем окнам, качается **после** эксфильтрации;
* 3.7 МБ TLS application-data к `93.184.216.34` / `151.101.1.69`;
* mDNS (`android-*`, `nas-01.local`), NTP, ping'и, ARP;
* внутренние DTMF `105` (RFC2833) и `8BA4D3928882` (in-band, t=855 с — уже после слива);
* 30 из 36 RTP-потоков содержат синтетический шум A-law амплитудой ±5 (12 уникальных байт) — именно поэтому «живые» потоки так легко отделяются.

---

## 11. Чему учит задача

* **Один звонок — не один DTMF-канал.** Wireshark показывает только RFC2833; тоны в полезной нагрузке надо искать самому (Goertzel / спектрограмма). Статистика уникальных значений сэмплов — дешёвый способ найти «живые» потоки среди шума.
* **Паузы в потоке цифр — это сигнал.** Регулярный шаг 0.58 с и разрывы 1.78 с ровно через 4 цифры — прямой намёк на второй канал.
* **Перехлёст фрагментов.** Совпадение `…BA`/`BA…` и `…89`/`89…` — маркер сшивки, а не мусор; без него полный ключ не собрать.
* **Эксфильтрация может быть «размазана» по протоколам.** Детект по одному каналу (например, только SMTP) пропустил бы 2/3 файла.

## 12. IoC

```
198.51.100.66            — внешний транк / C2 (SIP, TFTP:69, HTTP:80, SMTP:25)
mail.att-node.net        — DNS A → 198.51.100.66
node.sync@mail.att-node.net
svc-trunk@198.51.100.66  — SIP From, UA: MicroSIP-Lite 3.21.3
10.20.30.77              — скомпрометированная станция ws.corp
POST /u/upload.php       — boundary ----PBXForm*
TFTP WRQ pbx_backup.part*
SMTP subject: [sync] node report, MIME boundary NXSYNC42
магия SOLPBKCH / SOLPBK01
```

**Рекомендации:** закрыть TFTP на АТС, запретить исходящий SMTP/TFTP с рабочих станций, требовать аутентификацию на SIP-транке, отключить `remote_config_sync`, сменить admin-пароль (`password`), логировать DTMF на сервисных добавочных.

## 13. Артефакты

| Файл | Описание |
|---|---|
| `pbx_backup.solpbk` | собранный из 3 чанков контейнер, 1868 Б |
| `pbx_backup.conf` | расшифрованный конфиг, 1811 Б, CRC32 `9e34e966` |

## Проверка

```bash
cd challenges/solar-03-pbx-sabotage
python3 solve.py
```

Нужен `tshark` в `PATH`. Скрипт сам извлекает DTMF, чанки, контейнер и расшифровывает бэкап.
