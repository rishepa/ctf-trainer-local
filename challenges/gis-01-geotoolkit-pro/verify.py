#!/usr/bin/env python3
"""GeoToolkit Pro — проверка того, что константы solve.py реально лежат
внутри files/geotoolkit-pro.

Скрипт распаковывает PyInstaller onefile во временную подпапку рядом с
заданием, читает main.pyc через xdis и сравнивает константы модуля.
Временная папка удаляется в finally, files/ не изменяется.

Запуск:  python3 verify.py
Зависимости: pyinstxtractor-ng, xdis (обе офлайн).
"""
import shutil
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True

BASE = Path(__file__).resolve().parent
BIN = BASE / 'files' / 'geotoolkit-pro'
TMP = BASE / '.verify_tmp'

sys.path.insert(0, str(BASE))
import solve  # noqa: E402


def main() -> None:
    raw = BIN.read_bytes()
    print(f'binary           = {BIN.name} ({len(raw)} байт)')
    print(f'_BLOB в сыром ELF = {solve._BLOB.encode() in raw} (ожидается False: PYZ сжат)')
    print(f'PyInstaller      = {b"PyInstaller" in raw}')

    tool = shutil.which('pyinstxtractor-ng')
    if not tool:
        print('[!] pyinstxtractor-ng не найден; проверка pyc пропущена')
        return

    shutil.rmtree(TMP, ignore_errors=True)
    TMP.mkdir()
    try:
        proc = subprocess.run(
            [tool, str(BIN)],
            cwd=str(TMP),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            timeout=300,
        )
        print('--- pyinstxtractor-ng (хвост) ---')
        print('\n'.join(proc.stdout.strip().splitlines()[-6:]))

        main_pyc = TMP / f'{BIN.name}_extracted' / 'main.pyc'
        if not main_pyc.is_file():
            print(f'[!] не найден {main_pyc}')
            return

        from xdis import load_module

        res = load_module(str(main_pyc))
        co = res[3]
        consts = co.co_consts
        # Порядок констант в main.pyc:
        # docstring, 0, None, _SEED, _A, _C, _CHK, _LEN, _BLOB
        found = {
            '_SEED': consts[3],
            '_A': consts[4],
            '_C': consts[5],
            '_CHK': consts[6],
            '_LEN': consts[7],
            '_BLOB': consts[8],
        }
        expected = {
            '_SEED': solve._SEED,
            '_A': solve._A,
            '_C': solve._C,
            '_CHK': solve._CHK,
            '_LEN': solve._LEN,
            '_BLOB': solve._BLOB,
        }
        print('--- константы из main.pyc ---')
        ok = True
        for name in expected:
            same = found[name] == expected[name]
            ok &= same
            print(f'{name:6} = {str(found[name])[:72]:72} match={same}')
        print('все константы совпали =', ok)
    finally:
        shutil.rmtree(TMP, ignore_errors=True)


if __name__ == '__main__':
    main()
