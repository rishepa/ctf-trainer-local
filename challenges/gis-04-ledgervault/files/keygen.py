#!/usr/bin/env python3
# Фрагмент LedgerVault: как секрет vault кладётся на хранение.
# Секрет шифруется AES-256-CBC, а ключ AES заворачивается публичным RSA-ключом сервиса.
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad

def store_secret(secret: bytes, iv: bytes, key: bytes, e: int, n: int):
    blob = AES.new(key, AES.MODE_CBC, iv).encrypt(pad(secret, 16))  # -> params: blob
    wrapped = pow(int.from_bytes(iv + key, 'big'), e, n)            # -> params: c
    return blob, wrapped

def gen_service_key(bits=512):
    p, q = _fast_prime_pair(bits)   # быстрая внутренняя генерация пары
    return p * q, 65537
