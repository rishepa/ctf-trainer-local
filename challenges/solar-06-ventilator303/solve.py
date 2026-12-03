#!/usr/bin/env python3
"""ventilator303 solver.

Pipeline:
  WAV --(FSK 1200/2400 Hz, 1200 baud, slot correlation)--> bits
      --(UART 8N1, LSB first)--> "VENTILATOR-303 TAPE" header + .tap (CRC-CCITT)
      --(ZX Spectrum TAP blocks)--> Z80 machine code loaded at 0x8000
      --(Z80 reverse: glibc LCG seed 0x19870419, XOR + permutation)--> flag

Pure Python standard library (wave / array / math / binascii / struct).
"""

import sys
import os
import wave
import math
import array
import binascii
import struct

# ---- Signal / framing constants -------------------------------------------
BAUD = 1200.0
F_MARK = 1200.0          # logic 0
F_SPACE = 2400.0         # logic 1
DATA_START_S = 15.0      # start of the FSK data burst
DATA_END_S = 157.6       # end of the FSK data burst
UART_LEN = 10            # 8N1: start + 8 data + stop

# ZX Spectrum machine-code addresses (code base is 0x8000).
CODE_BASE = 0x8000
SEED_ADDR = 0x83D4
PERM_ADDR = 0x83D8
ENC_ADDR = 0x8403
FLAG_LEN = 43


def load_wav(path):
    with wave.open(path, "rb") as w:
        if w.getnchannels() != 1 or w.getsampwidth() != 2:
            raise SystemExit("expected mono 16-bit PCM")
        fs = w.getframerate()
        n = w.getnframes()
        data = array.array("h")
        data.frombytes(w.readframes(n))
    return fs, data


def build_coeffs(fs, f0, f1, max_n):
    c0 = [complex(math.cos(2 * math.pi * k * f0 / fs),
                  -math.sin(2 * math.pi * k * f0 / fs)) for k in range(max_n)]
    c1 = [complex(math.cos(2 * math.pi * k * f1 / fs),
                  -math.sin(2 * math.pi * k * f1 / fs)) for k in range(max_n)]
    return c0, c1


def slot_metric(samples, start, slot, c0, c1):
    """Return |X(f0)|, |X(f1)| for one bit slot starting at fractional `start`."""
    i0 = int(round(start))
    i1 = int(round(start + slot))
    x0 = 0j
    x1 = 0j
    for k in range(i1 - i0):
        v = samples[i0 + k]
        x0 += v * c0[k]
        x1 += v * c1[k]
    return abs(x0), abs(x1)


def find_offset(samples, fs, slot, c0, c1):
    """Search the fractional slot origin maximising median |correlation margin|."""
    t0 = DATA_START_S * fs
    t1 = t0 + 1.0 * fs  # first second of data
    best_med = -1.0
    best_off = 0.0
    # 0.25-sample resolution over one slot.
    steps = int(round(slot * 4))
    for si in range(steps):
        off = si * 0.25
        margins = []
        s = t0 + off
        while s + slot <= t1:
            m0, m1 = slot_metric(samples, s, slot, c0, c1)
            tot = m0 + m1
            if tot > 0:
                margins.append(abs(m0 - m1) / tot)
            s += slot
        if not margins:
            continue
        margins.sort()
        med = margins[len(margins) // 2]
        if med > best_med:
            best_med = med
            best_off = off
    return best_off


def demodulate(samples, fs, slot, off, c0, c1):
    base = DATA_START_S * fs + off
    end = DATA_END_S * fs
    bits = []
    j = 0
    while base + (j + 1) * slot <= end:
        m0, m1 = slot_metric(samples, base + j * slot, slot, c0, c1)
        tot = m0 + m1
        if tot == 0:
            bits.append(0)
        else:
            m = (m0 - m1) / tot
            bits.append(1 if m < 0 else 0)
        j += 1
    return bits


def decode_uart(bits, length, off):
    """Decode consecutive 8N1 frames starting at bit `off`."""
    out = bytearray()
    k = off
    n = len(bits)
    while k + length <= n:
        if bits[k] != 0 or bits[k + length - 1] != 1:
            break
        val = 0
        for b in range(1, length - 1):
            val |= bits[k + b] << (b - 1)
        out.append(val)
        k += length
    return bytes(out)


def recover_stream(bits):
    """Try candidate UART phase offsets until the tape header appears."""
    for off in range(UART_LEN):
        data = decode_uart(bits, UART_LEN, off)
        if b"VENTILATOR" in data:
            return data
    raise SystemExit("UART sync not found")


def parse_tape(stream):
    """Parse the 'VENTILATOR-303 TAPE' wrapper and return the .tap bytes."""
    hs = stream.find(b"VENTILATOR")
    if hs < 0:
        raise SystemExit("tape header not found")
    hs -= 2  # two leading 'U' sync bytes
    end = stream.find(b"\r\n\r\n", hs)
    if end < 0:
        raise SystemExit("tape header terminator not found")
    header = stream[hs:end].decode("ascii")
    payload = end + 4

    length = checksum = None
    for line in header.splitlines():
        if line.startswith("LEN:"):
            length = int(line.split(":", 1)[1].strip())
        elif line.startswith("CSUM:"):
            checksum = int(line.split(":", 1)[1].strip(), 16)
    if length is None or checksum is None:
        raise SystemExit("incomplete tape header")

    tap = stream[payload:payload + length]
    crc = binascii.crc_hqx(tap, 0xFFFF)
    if crc != checksum:
        raise SystemExit("TAP CRC mismatch: %04x != %04x" % (crc, checksum))
    return tap


def parse_tap_blocks(tap):
    blocks = []
    p = 0
    while p + 2 <= len(tap):
        blen = struct.unpack("<H", tap[p:p + 2])[0]
        p += 2
        blocks.append(tap[p:p + blen])
        p += blen
    return blocks


def extract_code(blocks):
    """Return machine-code bytes from the CODE data block."""
    # Block layout: 0 header(Program), 1 BASIC, 2 header(Bytes), 3 CODE.
    if len(blocks) < 4:
        raise SystemExit("unexpected TAP block count")
    data = blocks[3]
    if data[0] != 0xFF:
        raise SystemExit("CODE block missing data flag")
    return data[1:-1]  # strip data flag and trailing checksum


def decrypt_flag(code):
    off_seed = SEED_ADDR - CODE_BASE
    off_perm = PERM_ADDR - CODE_BASE
    off_enc = ENC_ADDR - CODE_BASE

    seed = int.from_bytes(code[off_seed:off_seed + 4], "little")
    perm = list(code[off_perm:off_perm + FLAG_LEN])
    enc = list(code[off_enc:off_enc + FLAG_LEN])
    if sorted(perm) != list(range(FLAG_LEN)):
        raise SystemExit("permutation table is invalid")

    state = seed
    flag = [0] * FLAG_LEN
    for i in range(FLAG_LEN):
        state = (state * 1103515245 + 12345) & 0xFFFFFFFF
        flag[perm[i]] = enc[i] ^ ((state >> 16) & 0xFF)
    return bytes(flag).decode("ascii")


def main():
    if len(sys.argv) > 1:
        path = sys.argv[1]
    else:
        here = os.path.dirname(os.path.abspath(__file__))
        path = os.path.join(here, "files", "ventilator303.wav")

    fs, samples = load_wav(path)
    slot = fs / BAUD
    c0, c1 = build_coeffs(fs, F_MARK, F_SPACE, int(math.ceil(slot)) + 2)

    off = find_offset(samples, fs, slot, c0, c1)
    bits = demodulate(samples, fs, slot, off, c0, c1)
    stream = recover_stream(bits)
    tap = parse_tape(stream)
    code = extract_code(parse_tap_blocks(tap))
    flag = decrypt_flag(code)

    print(flag)


if __name__ == "__main__":
    main()
