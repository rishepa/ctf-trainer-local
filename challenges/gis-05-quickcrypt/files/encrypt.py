#!/usr/bin/env python3
# Фрагмент рассыльщика QuickCrypt: один и тот же токен уходит партнёрам,
# каждому под его публичным ключом (e, n_i).
def encrypt(msg_int, e, n):
    return pow(msg_int, e, n)
