#!/usr/bin/env python3
"""Перехват: радиопередача — декодер AFSK на чистом Python.

Параметры сигнала (из анализа WAV):
  * два тона: 1500 Гц (mark = 1) и 2300 Гц (space = 0);
  * скорость 100 бод (10 мс на символ);
  * асинхронный UART, 8 бит данных, без чётности, 1 стоп-бит (8N1),
    биты данных передаются младшим битом вперёд (LSB first).

Скрипт:
  1. находит в WAV участок с тонами 1500/2300 Гц (это FSK-передача,
     а не SSTV-картинка и не морзянка);
  2. подбирает выравнивание символьной сетки;
  3. демодулирует тоны в биты и разбирает UART-кадры;
  4. склеивает base32-строку и декодирует флаг.

Запуск:
    python3 solve.py [files/transmission.wav]
"""
import array
import base64
import math
import re
import sys
import wave
from pathlib import Path

MARK_HZ = 1500.0
SPACE_HZ = 2300.0
BAUD = 100.0


def load_wav(path):
    """Читает WAV и возвращает (samples, sample_rate)."""
    with wave.open(str(path), "rb") as w:
        if w.getnchannels() != 1 or w.getsampwidth() != 2:
            raise SystemExit("ожидается mono PCM 16-bit (как в transmission.wav)")
        sr = w.getframerate()
        n = w.getnframes()
        samples = array.array("h")
        samples.frombytes(w.readframes(n))
    return samples, sr


def goertzel(seg, freq, sr):
    """Энергия на частоте freq для окна seg (квадрат амплитуды)."""
    n = len(seg)
    if n == 0:
        return 0.0
    # ближайший целый бин ДПФ: при N=441, sr=44100 частоты 1500/2300
    # попадают ровно в бины 15 и 23
    k = int(0.5 + n * freq / sr)
    omega = 2.0 * math.pi * k / n
    coeff = 2.0 * math.cos(omega)
    s1 = s2 = 0.0
    for x in seg:
        s0 = x + coeff * s1 - s2
        s2 = s1
        s1 = s0
    return s1 * s1 + s2 * s2 - coeff * s1 * s2


def find_fsk_region(samples, sr):
    """Ищет самый длинный непрерывный участок, где доминируют 1500/2300 Гц."""
    win = int(sr * 0.010)          # 10 мс
    hop = int(sr * 0.005)          # шаг 5 мс
    spans = []
    for start in range(0, len(samples) - win, hop):
        seg = samples[start:start + win]
        total = sum(x * x for x in seg)
        if total == 0:
            continue
        e_mark = goertzel(seg, MARK_HZ, sr)
        e_space = goertzel(seg, SPACE_HZ, sr)
        # у чистого тона энергия в одном бине ~N/2 от полной энергии окна
        if (e_mark + e_space) / total > 20.0 and max(e_mark, e_space) / total > 15.0:
            spans.append((start, start + win))

    runs = []
    for start, end in spans:
        if runs and start <= runs[-1][1] + hop:
            runs[-1] = (runs[-1][0], max(runs[-1][1], end))
        else:
            runs.append((start, end))
    if not runs:
        raise SystemExit("не найден участок AFSK 1500/2300 Гц")
    return max(runs, key=lambda r: r[1] - r[0])


def classify(samples, sr, offset, nsym):
    """Возвращает список битов: 1 = 1500 Гц (mark), 0 = 2300 Гц (space)."""
    spb = sr / BAUD
    bits = []
    for i in range(nsym):
        start = int(offset + i * spb)
        seg = samples[start:start + int(spb)]
        if len(seg) < int(spb):
            break
        e_mark = goertzel(seg, MARK_HZ, sr)
        e_space = goertzel(seg, SPACE_HZ, sr)
        bits.append(1 if e_mark > e_space else 0)
    return bits


def align(samples, sr, region_start):
    """Подбирает смещение символьной сетки по максимальной уверенности тонов."""
    spb = int(sr / BAUD)
    best = (region_start, -1.0)
    # грубый проход, затем уточнение до одного отсчёта
    for step, radius in ((max(1, spb // 40), spb), (1, max(1, spb // 40))):
        base = best[0] if best[1] >= 0 else region_start
        lo = base - radius if best[1] >= 0 else base
        hi = base + radius + 1
        for off in range(lo, hi, step):
            if off < 0:
                continue
            score = 0.0
            for i in range(60):
                start = int(off + i * spb)
                seg = samples[start:start + spb]
                if len(seg) < spb:
                    break
                e1 = goertzel(seg, MARK_HZ, sr)
                e2 = goertzel(seg, SPACE_HZ, sr)
                score += abs(e1 - e2) / (e1 + e2 + 1.0)
            if score > best[1]:
                best = (off, score)
    return best[0]


def decode_uart(bits):
    """Разбирает поток битов как непрерывные кадры UART 8N1 (LSB first)."""
    chars = []
    i = 0
    while i + 9 < len(bits):
        if bits[i] != 0:          # ждём старт-бит (0)
            i += 1
            continue
        if bits[i + 9] != 1:      # проверяем стоп-бит
            i += 1
            continue
        value = 0
        for k in range(8):
            value |= bits[i + 1 + k] << k
        if 32 <= value <= 126:
            chars.append(chr(value))
            i += 10
        else:
            i += 1
    return "".join(chars)


def main():
    default = Path(__file__).resolve().parent / "files" / "transmission.wav"
    path = Path(sys.argv[1]) if len(sys.argv) > 1 else default

    samples, sr = load_wav(path)
    print(f"[*] {path}: {len(samples)} отсчётов, {sr} Гц, "
          f"{len(samples) / sr:.2f} с")

    start, end = find_fsk_region(samples, sr)
    print(f"[*] AFSK-участок: {start / sr:.2f}…{end / sr:.2f} с")

    offset = align(samples, sr, start)
    print(f"[*] выравнивание: отсчёт {offset} ({offset / sr:.4f} с)")

    bits = classify(samples, sr, offset, int((end - start) / (sr / BAUD)) + 20)
    text = decode_uart(bits)
    print(f"[*] UART-поток: {text!r}")

    m = re.search(r"[A-Z2-7]{16,}={0,6}", text)
    if not m:
        raise SystemExit("base32-строка не найдена")
    b32 = m.group(0)
    b32 += "=" * (-len(b32) % 8)
    print(f"[*] base32: {b32}")
    flag = base64.b32decode(b32).decode()
    print(f"[+] {flag}")


if __name__ == "__main__":
    main()
