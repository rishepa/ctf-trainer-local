#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
PBX-саботаж (solar-03) — воспроизводимое решение.

Цепочка:
  1) RFC2833 DTMF из звонков на добавочный 108;
  2) in-band DTMF (тоны G.711 A-law) из RTP-потоков;
  3) склейка звонка 3 по времени и трёх фрагментов кода по перехлёсту;
  4) сборка трёх эксфильтрованных чанков (TFTP + HTTP + SMTP);
  5) PBKDF2-HMAC-SHA256 + AES-256-CTR -> конфиг АТС -> флаг.

Зависимости: python3 (stdlib) + tshark (разбор pcapng).
AES-256-CTR реализован здесь же, чтобы не тянуть сторонние пакеты.
"""

import base64
import hashlib
import math
import os
import re
import struct
import subprocess
import sys
import zlib
from collections import defaultdict

def log(msg):
    """Диагностика идёт в stderr; stdout должен содержать только флаг."""
    print(msg, file=sys.stderr)


HERE = os.path.dirname(os.path.abspath(__file__))
PCAP = os.path.join(HERE, "files", "pbx_capture.pcapng")
NODE_REPORT = os.path.join(HERE, "files", "node_report.dat")
TSHARK = os.environ.get("TSHARK", "tshark")


# --------------------------------------------------------------------------
# tshark helper
# --------------------------------------------------------------------------
def tshark(*args):
    cmd = [TSHARK, "-r", PCAP, *args]
    res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                         text=True)
    if res.returncode != 0:
        sys.stderr.write(res.stderr)
        raise RuntimeError("tshark failed: %r" % (cmd,))
    return res.stdout


# --------------------------------------------------------------------------
# DTMF, канал 1: RFC2833 / telephone-event
# --------------------------------------------------------------------------
DTMF_MAP = {
    0: "0", 1: "1", 2: "2", 3: "3", 4: "4",
    5: "5", 6: "6", 7: "7", 8: "8", 9: "9",
    10: "*", 11: "#", 12: "A", 13: "B", 14: "C", 15: "D",
}


def extract_rfc2833():
    """Возвращает список уникальных последовательностей:
    [(start_time, [ (time, digit), ... ]), ...]"""
    out = tshark(
        "-Y", "rtpevent",
        "-T", "fields",
        "-e", "frame.time_relative",
        "-e", "rtp.ssrc",
        "-e", "rtpevent.event_id",
        "-e", "rtp.timestamp",
    )
    per_ssrc = defaultdict(dict)  # ssrc -> {rtp_ts: (min_time, event_id)}
    for line in out.splitlines():
        parts = line.split("\t")
        if len(parts) < 4 or not parts[0] or not parts[3]:
            continue
        try:
            t = float(parts[0])
            ts = int(parts[3])
            ev = int(parts[2])
        except ValueError:
            continue
        cur = per_ssrc[parts[1]].get(ts)
        if cur is None or t < cur[0]:
            per_ssrc[parts[1]][ts] = (t, ev)

    seqs = []
    for ssrc in sorted(per_ssrc):
        events = sorted(
            ((t, DTMF_MAP.get(ev, "")) for ts, (t, ev) in per_ssrc[ssrc].items()),
            key=lambda x: x[0],
        )
        digits = "".join(d for _, d in events)
        seqs.append((events[0][0], events, digits))

    # двунаправленные потоки дают одинаковые последовательности — дедуп
    unique = {}
    for start, events, digits in seqs:
        if digits and (digits not in unique or start < unique[digits][0]):
            unique[digits] = (start, events)
    return sorted(((s, e, d) for d, (s, e) in unique.items()),
                  key=lambda x: x[0])


# --------------------------------------------------------------------------
# DTMF, канал 2: тоны внутри G.711 A-law RTP
# --------------------------------------------------------------------------
LOW_FREQS = [697.0, 770.0, 852.0, 941.0]
HIGH_FREQS = [1209.0, 1336.0, 1477.0, 1633.0]
DTMF_KEYS = [
    ["1", "2", "3", "A"],
    ["4", "5", "6", "B"],
    ["7", "8", "9", "C"],
    ["*", "0", "#", "D"],
]
SAMPLE_RATE = 8000


def alaw_to_linear(a):
    a ^= 0x55
    t = (a & 0x0F) << 4
    seg = (a & 0x70) >> 4
    if seg == 0:
        t += 8
    elif seg == 1:
        t += 0x108
    else:
        t = (t + 0x108) << (seg - 1)
    return t if (a & 0x80) else -t


def goertzel(samples, freq):
    k = 2.0 * math.pi * freq / SAMPLE_RATE
    c = 2.0 * math.cos(k)
    s1 = s2 = 0.0
    for v in samples:
        s0 = v + c * s1 - s2
        s2 = s1
        s1 = s0
    return s1 * s1 + s2 * s2 - c * s1 * s2


def decode_inband_stream(packets):
    """packets: [(rtp_timestamp, seq, frame_time, payload_bytes), ...]
    Возвращает [(tone_start_time, digit), ...]."""
    packets = sorted(packets, key=lambda p: (p[0], p[1]))
    samples = []
    times = []
    for _ts, _seq, t, payload in packets:
        for i, b in enumerate(payload):
            samples.append(alaw_to_linear(b))
            times.append(t + i / float(SAMPLE_RATE))

    win = 80            # 10 мс
    min_frames = 5      # >= 50 мс полезного тона
    segments = []
    cur = []
    for st in range(0, len(samples) - win, win):
        x = samples[st:st + win]
        rms = math.sqrt(sum(v * v for v in x) / float(win))
        # разрыв во времени = пауза в RTP (между группами цифр)
        contiguous = (not cur) or (times[st] - cur[-1][0] < 0.03)
        if rms > 1000.0 and contiguous:
            cur.append((times[st], x))
        else:
            if len(cur) >= min_frames:
                segments.append(cur)
            cur = []
    if len(cur) >= min_frames:
        segments.append(cur)

    tones = []
    for seg in segments:
        flat = [v for _t, frame in seg for v in frame]
        low = [goertzel(flat, f) for f in LOW_FREQS]
        high = [goertzel(flat, f) for f in HIGH_FREQS]
        li = max(range(4), key=lambda i: low[i])
        hi = max(range(4), key=lambda i: high[i])
        sl, sh = sorted(low), sorted(high)
        if sl[-1] <= 0 or sh[-1] <= 0:
            continue
        # настоящий DTMF даёт подавляющее превосходство победителя
        if sl[-1] / max(sl[-2], 1.0) < 5.0:
            continue
        if sh[-1] / max(sh[-2], 1.0) < 5.0:
            continue
        tones.append((seg[0][0], DTMF_KEYS[li][hi]))
    return tones


def extract_inband():
    """Возвращает список (start_time, [(time,digit)...], digits) для 'живых'
    RTP-потоков (у синтетического шума всего ~12 уникальных байт)."""
    out = tshark(
        "-Y", "rtp.p_type==8",
        "-T", "fields",
        "-e", "frame.time_relative",
        "-e", "rtp.ssrc",
        "-e", "rtp.seq",
        "-e", "rtp.timestamp",
        "-e", "rtp.payload",
    )
    per_ssrc = defaultdict(list)
    distinct = defaultdict(set)
    for line in out.splitlines():
        p = line.split("\t")
        if len(p) < 5 or not p[4]:
            continue
        try:
            t = float(p[0])
            seq = int(p[2])
            ts = int(p[3])
            payload = bytes.fromhex(p[4].replace(":", ""))
        except ValueError:
            continue
        per_ssrc[p[1]].append((ts, seq, t, payload))
        distinct[p[1]].update(payload)

    seqs = []
    for ssrc, packets in per_ssrc.items():
        if len(distinct[ssrc]) <= 50:      # синтетический A-law шум ±5
            continue
        tones = decode_inband_stream(packets)
        if not tones:
            continue
        digits = "".join(d for _t, d in tones)
        seqs.append((tones[0][0], tones, digits))

    # дедуп двунаправленных потоков
    unique = {}
    for start, tones, digits in seqs:
        if digits not in unique or start < unique[digits][0]:
            unique[digits] = (start, tones)
    return sorted(((s, e, d) for d, (s, e) in unique.items()),
                  key=lambda x: x[0])


# --------------------------------------------------------------------------
# Эксфильтрация: три чанка
# --------------------------------------------------------------------------
def parse_chunk(blob):
    if len(blob) < 18 or blob[:8] != b"SOLPBKCH":
        raise ValueError("bad chunk magic")
    idx = blob[8]
    total = blob[9]
    length = struct.unpack("<I", blob[10:14])[0]
    crc = struct.unpack("<I", blob[14:18])[0]
    payload = blob[18:18 + length]
    if len(payload) != length or len(blob) != 18 + length:
        raise ValueError("bad chunk length")
    if zlib.crc32(payload) & 0xFFFFFFFF != crc:
        raise ValueError("bad chunk crc")
    return idx, total, payload


def extract_tftp_chunk():
    out = tshark("-Y", "udp.srcport==51937", "-T", "fields",
                 "-e", "data.data")
    blocks = {}
    for line in out.splitlines():
        h = line.strip().replace(":", "")
        if not h:
            continue
        raw = bytes.fromhex(h)
        if len(raw) < 4 or raw[:2] != b"\x00\x03":   # TFTP DATA
            continue
        block = struct.unpack(">H", raw[2:4])[0]
        blocks[block] = raw[4:]
    if not blocks:
        raise RuntimeError("TFTP data not found")
    return b"".join(blocks[b] for b in sorted(blocks))


def follow_stream(stream_id):
    out = tshark("-q", "-z", "follow,tcp,raw,%d" % stream_id)
    c2s, s2c = [], []
    started = False
    for line in out.splitlines():
        if line.startswith("Follow:"):
            started = True
            continue
        if not started or line.startswith("==") or not line:
            continue
        if line.startswith("Node ") or line.startswith("Filter:"):
            continue
        if line.startswith("\t"):
            chunk = line[1:].strip()
            target = s2c
        else:
            chunk = line.strip()
            target = c2s
        if not re.fullmatch(r"[0-9a-fA-F]+", chunk) or len(chunk) % 2:
            continue
        target.append(bytes.fromhex(chunk))
    return b"".join(c2s), b"".join(s2c)


def extract_http_chunk():
    info = tshark("-Y", 'http.request.uri contains "upload"',
                  "-T", "fields", "-e", "tcp.stream")
    streams = sorted({int(x) for x in info.split() if x.strip().isdigit()})
    if not streams:
        raise RuntimeError("HTTP upload stream not found")
    c2s, _ = follow_stream(streams[0])
    pos = c2s.find(b"SOLPBKCH")
    if pos < 0:
        raise RuntimeError("HTTP chunk magic not found")
    # длина из заголовка чанка
    length = struct.unpack("<I", c2s[pos + 10:pos + 14])[0]
    return c2s[pos:pos + 18 + length]


def extract_smtp_chunk():
    info = tshark("-Y", "smtp", "-T", "fields", "-e", "tcp.stream")
    streams = sorted({int(x) for x in info.split() if x.strip().isdigit()})
    if not streams:
        raise RuntimeError("SMTP stream not found")
    c2s, _ = follow_stream(streams[0])
    body = c2s
    d = body.find(b"DATA\r\n")
    if d >= 0:
        body = body[d + 6:]
    end = body.find(b"\r\n.\r\n")
    if end >= 0:
        body = body[:end]
    marker = b"Content-Transfer-Encoding: base64"
    p = body.find(marker)
    if p < 0:
        raise RuntimeError("SMTP base64 attachment not found")
    p += len(marker)
    # пропускаем заголовки до пустой строки
    q = body.find(b"\r\n\r\n", p)
    if q < 0:
        raise RuntimeError("SMTP MIME body not found")
    b64 = body[q + 4:]
    # обрезаем по MIME-boundary
    for stop in (b"\r\n--", b"\n--"):
        k = b64.find(stop)
        if k >= 0:
            b64 = b64[:k]
            break
    b64 = re.sub(rb"\s+", b"", b64)
    data = base64.b64decode(b64)
    if data[:8] != b"SOLPBKCH":
        raise RuntimeError("SMTP attachment magic mismatch")
    return data


# --------------------------------------------------------------------------
# AES-256 (только шифрование блока) + CTR — stdlib-only
# --------------------------------------------------------------------------
SBOX = [
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
]
RCON = [0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36]


def _xtime(x):
    return ((x << 1) ^ 0x1B) & 0xFF if x & 0x80 else (x << 1) & 0xFF


def _mul(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        a = _xtime(a)
        b >>= 1
    return r


def aes256_expand_key(key):
    assert len(key) == 32
    nk, nr = 8, 14
    w = [list(key[4 * i:4 * i + 4]) for i in range(nk)]
    for i in range(nk, 4 * (nr + 1)):
        temp = list(w[i - 1])
        if i % nk == 0:
            temp = temp[1:] + temp[:1]
            temp = [SBOX[b] for b in temp]
            temp[0] ^= RCON[i // nk - 1]
        elif i % nk == 4:
            temp = [SBOX[b] for b in temp]
        w.append([w[i - nk][j] ^ temp[j] for j in range(4)])
    return w


def aes256_encrypt_block(block, w):
    nr = 14
    s = [list(block[i::4]) for i in range(4)]  # s[r][c], column-major input

    def add_round_key(rnd):
        for c in range(4):
            for r in range(4):
                s[r][c] ^= w[rnd * 4 + c][r]

    add_round_key(0)
    for rnd in range(1, nr + 1):
        for r in range(4):
            for c in range(4):
                s[r][c] = SBOX[s[r][c]]
        # ShiftRows
        for r in range(1, 4):
            s[r] = s[r][r:] + s[r][:r]
        if rnd != nr:
            for c in range(4):
                a0, a1, a2, a3 = s[0][c], s[1][c], s[2][c], s[3][c]
                s[0][c] = _mul(a0, 2) ^ _mul(a1, 3) ^ a2 ^ a3
                s[1][c] = a0 ^ _mul(a1, 2) ^ _mul(a2, 3) ^ a3
                s[2][c] = a0 ^ a1 ^ _mul(a2, 2) ^ _mul(a3, 3)
                s[3][c] = _mul(a0, 3) ^ a1 ^ a2 ^ _mul(a3, 2)
        add_round_key(rnd)
    return bytes(s[r][c] for c in range(4) for r in range(4))


def aes256_ctr(key, iv, data):
    w = aes256_expand_key(key)
    counter = int.from_bytes(iv, "big")
    out = bytearray()
    for off in range(0, len(data), 16):
        ks = aes256_encrypt_block(counter.to_bytes(16, "big"), w)
        chunk = data[off:off + 16]
        out.extend(a ^ b for a, b in zip(chunk, ks))
        counter = (counter + 1) & ((1 << 128) - 1)
    return bytes(out)


# --------------------------------------------------------------------------
# main
# --------------------------------------------------------------------------
def main():
    if not os.path.exists(PCAP):
        sys.exit("missing %s" % PCAP)

    # --- 1. RFC2833 -------------------------------------------------------
    rfc = extract_rfc2833()
    call1 = next((e for e in rfc if e[0] < 300 and len(e[2]) >= 10), None)
    call3_rfc = next((e for e in rfc if 600 < e[0] < 700 and len(e[2]) >= 10), None)
    if not call1 or not call3_rfc:
        sys.exit("RFC2833 call fragments not found")
    R1, R1_events = call1[2], call1[1]
    log("[+] RFC2833 call 1: %s" % R1)
    log("[+] RFC2833 call 3: %s" % call3_rfc[2])

    # --- 2. in-band DTMF --------------------------------------------------
    inband = extract_inband()
    call2 = next((e for e in inband if 400 < e[0] < 550), None)
    call3_ib = next((e for e in inband if 600 < e[0] < 700), None)
    if not call2 or not call3_ib:
        sys.exit("in-band call fragments not found")
    C2 = call2[2]
    log("[+] in-band call 2: %s" % C2)
    log("[+] in-band call 3: %s" % call3_ib[2])

    # --- 3. склейка звонка 3 по времени ----------------------------------
    merged = sorted(
        [(t, d) for t, d in call3_rfc[1]] + [(t, d) for t, d in call3_ib[1]],
        key=lambda x: x[0],
    )
    M3 = "".join(d for _t, d in merged)
    log("[+] merged call 3: %s (%d)" % (M3, len(M3)))

    # фрагменты перекрываются двумя последними символами
    if not (R1[-2:] == C2[:2] and C2[-2:] == M3[:2]):
        sys.exit("overlap check failed: %r %r %r" % (R1[-2:], C2[:2], C2[-2:]))
    FULL = R1 + C2[2:] + M3[2:]
    log("[+] activation code: %s (%d)" % (FULL, len(FULL)))

    # --- 4. три эксфильтрованных чанка -----------------------------------
    tftp_blob = extract_tftp_chunk()
    http_blob = extract_http_chunk()
    try:
        smtp_blob = extract_smtp_chunk()
    except Exception as exc:
        log("[!] SMTP extraction failed (%s), using node_report.dat" % exc)
        smtp_blob = open(NODE_REPORT, "rb").read()

    chunks = {}
    total = None
    for name, blob in (("TFTP", tftp_blob), ("HTTP", http_blob), ("SMTP", smtp_blob)):
        idx, tot, payload = parse_chunk(blob)
        chunks[idx] = payload
        total = tot
        log("[+] chunk %s: idx=%d total=%d payload=%d" % (name, idx, tot, len(payload)))
        if os.path.exists(NODE_REPORT) and name == "SMTP":
            nr = open(NODE_REPORT, "rb").read()
            assert nr == blob, "SMTP attachment differs from node_report.dat"
    if sorted(chunks) != list(range(total)):
        sys.exit("missing chunks")
    container = b"".join(chunks[i] for i in range(total))
    log("[+] container: %d bytes" % len(container))

    # --- 5. контейнер + расшифровка --------------------------------------
    assert container[:8] == b"SOLPBK01", container[:8]
    iters = struct.unpack("<I", container[9:13])[0]
    salt = container[13:29]
    iv = container[29:45]
    ct_len = struct.unpack("<I", container[45:49])[0]
    crc = struct.unpack("<I", container[53:57])[0]
    ct = container[57:57 + ct_len]
    log("[+] PBKDF2 iters=%d salt=%s iv=%s ct=%d crc=%08x" %
          (iters, salt.hex(), iv.hex(), len(ct), crc))

    key = hashlib.pbkdf2_hmac("sha256", FULL.encode(), salt, iters, 32)
    plaintext = aes256_ctr(key, iv, ct)
    got = zlib.crc32(plaintext) & 0xFFFFFFFF
    if got != crc:
        sys.exit("crc mismatch after decrypt: %08x != %08x" % (got, crc))
    log("[+] plaintext CRC32 ok: %08x" % got)

    text = plaintext.decode("utf-8", "replace")
    m = re.search(r"SOLARCTF\{[^}]+\}", text)
    if not m:
        sys.exit("flag not found in decrypted config")
    print(m.group(0))


if __name__ == "__main__":
    main()
