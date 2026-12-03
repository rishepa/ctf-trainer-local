#!/usr/bin/env python3
"""SatNet — локальный офлайн-солвер (без сети).

Оригинальный сервис выдаёт nonce и ждёт 16 hex-символов токена. В бинарнике
files/satnet-validator жёстко прописан путь "/flag.txt"; для локального запуска
делаем копию satnet-validator.local и заменяем этот путь на относительный
"flag.txt". Замена байт-в-байт по длине, чтобы не сдвинуть .rodata и не
поломать rip-relative ссылки:

    b"/flag.txt\\x00"  (10 байт)  ->  b"flag.txt\\x00\\x00"  (10 байт)

Затем запускаем копию с cwd = папка задания, где лежит flag.txt.

Запуск:  python3 solve.py
"""
import re
import subprocess
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parent
SRC = BASE / 'files' / 'satnet-validator'
LOCAL = BASE / 'satnet-validator.local'
OLD = b'/flag.txt\x00'
NEW = b'flag.txt\x00\x00'


def rol16(x: int, n: int) -> int:
    return ((x << n) | (x >> (16 - n))) & 0xFFFF


def stage1(nonce: bytes) -> int:
    """16-битное состояние из 8 байт nonce."""
    s = 0x9E37
    for b in nonce:
        s ^= b
        s = rol16(s, 3)
        s = (s + ((s >> 5) ^ 0x2545)) & 0xFFFF
    return s


def stage2(s: int, nonce: bytes) -> bytes:
    """LFSR-генератор (тапы 15,13,12,10; 11 тактов на байт)."""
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


def ensure_local_binary() -> None:
    """Готовим подпатченный бинарник, не изменяя files/."""
    data = SRC.read_bytes()
    if OLD in data:
        patched = data.replace(OLD, NEW)
    elif NEW in data:
        patched = data  # уже пропатчен
    else:
        raise SystemExit('не найден путь /flag.txt в files/satnet-validator')
    if len(patched) != len(data):
        raise SystemExit('патч изменил длину файла — так нельзя')
    if not LOCAL.exists() or LOCAL.read_bytes() != patched:
        LOCAL.write_bytes(patched)
    LOCAL.chmod(0o755)
    print(f'patched binary = {LOCAL.name} ({len(patched)} байт, /flag.txt -> flag.txt)')


def main() -> None:
    ensure_local_binary()

    proc = subprocess.Popen(
        [str(LOCAL)],
        cwd=str(BASE),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    buf = b''
    while b'token>' not in buf:
        chunk = proc.stdout.read(1)
        if not chunk:
            break
        buf += chunk

    m = re.search(rb'nonce: ([0-9a-f]+)', buf)
    if not m:
        print(buf.decode('utf-8', errors='replace'))
        raise SystemExit('не удалось разобрать nonce')
    nonce = bytes.fromhex(m.group(1).decode())
    token = stage2(stage1(nonce), nonce)
    print(f'nonce = {nonce.hex()}')
    print(f'token = {token.hex()}')

    proc.stdin.write(token.hex().encode() + b'\n')
    proc.stdin.flush()
    rest = proc.stdout.read()
    transcript = (buf + rest).decode('utf-8', errors='replace')
    print('--- вывод satnet-validator.local ---')
    print(transcript.rstrip())
    print('--- конец вывода ---')
    if 'AUTH OK' not in transcript:
        sys.exit(1)


if __name__ == '__main__':
    main()
