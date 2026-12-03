#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Кроссплатформенная проверка флагов тренажёра.

Пересчитывает флаг из файлов задания, запуская готовый solve.py, и сравнивает
результат с flag.txt. Работает на Linux, macOS и Windows — нужен только Python
3.10+ (для части заданий — внешние инструменты вроде tshark, wine или docker,
без них задание помечается как пропущенное).

Запуск:
    python verify.py            — проверить всё, что возможно
    python verify.py <id>       — проверить одно задание
"""
from __future__ import annotations

import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
CH = HERE / "challenges"
CATALOG = HERE / "challenges.json"

DEFAULT_TIMEOUT = 300
SOLAR_TIMEOUT = 900
IS_WINDOWS = os.name == "nt"
IS_LINUX = sys.platform.startswith("linux")

# Задания, чей solve.py запускает Linux-бинарник (ELF).
LINUX_ONLY = {
    "gis-01-geotoolkit-pro": "solve.py запускает Linux-бинарник",
    "gis-02-nulllicense": "solve.py запускает Linux-бинарник",
    "gis-03-satnet": "solve.py запускает Linux-бинарник",
    "solar-09-forens2": "solve.py запускает Linux-бинарник и использует /tmp",
}

# Внешние инструменты и модули, без которых проверка не имеет смысла.
TOOLS = {
    "gis-08-keylog": ("tshark",),
    "solar-03-pbx-sabotage": ("tshark",),
    "liga-01-code-locker": ("wine",),
    "cyberolymp-02-far-side": ("docker",),
}
MODULES = {
    "gis-04-ledgervault": ("gmpy2", "Crypto"),
    "gis-05-quickcrypt": ("gmpy2",),
}


def norm(value: str) -> str:
    return "".join(value.split())


def read_flag(cid: str) -> str:
    try:
        return (CH / cid / "flag.txt").read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def decode(data: bytes) -> str:
    return data.decode("utf-8", "replace")


def child_env() -> dict[str, str]:
    env = os.environ.copy()
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    return env


def run(cmd: list[str], cwd: Path, timeout: int) -> tuple[int, str]:
    kwargs = {}
    if IS_WINDOWS:
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(cwd),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            env=child_env(),
            **kwargs,
        )
    except subprocess.TimeoutExpired:
        return 124, f"⏱ проверка не уложилась в {timeout} с"
    except OSError as exc:
        return 127, f"не удалось запустить {cmd[0]}: {exc}"
    return proc.returncode, decode(proc.stdout) + decode(proc.stderr)


def missing_tools(cid: str) -> str:
    if cid in LINUX_ONLY and not IS_LINUX:
        return LINUX_ONLY[cid]
    for tool in TOOLS.get(cid, ()):
        if not shutil.which(tool):
            return f"не найден {tool}"
    for module in MODULES.get(cid, ()):
        if importlib.util.find_spec(module) is None:
            return f"не установлен модуль {module}"
    return ""


def run_solar_02(d: Path) -> tuple[int, str]:
    """Аудитор принимает программу-решение; флаг берётся из окружения сервиса."""
    tmp = Path(tempfile.mkdtemp(prefix="zr_check_"))
    try:
        for name in ("service.py", "pack.py"):
            src = d / "files" / name
            if src.is_file():
                shutil.copy2(src, tmp / name)
        shutil.copy2(d / "solve.py", tmp / "prog.py")
        return run([sys.executable, "service.py", "prog.py"], tmp, 120)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def check(cid: str) -> tuple[str, str]:
    """Возвращает ('pass' | 'fail' | 'skip', пояснение)."""
    d = CH / cid
    want = read_flag(cid)
    if not d.is_dir():
        return "skip", "нет папки задания"
    if not want:
        return "fail", "нет flag.txt"

    reason = missing_tools(cid)
    if reason:
        return "skip", reason

    if cid == "solar-02-zero-report":
        code, out = run_solar_02(d)
        last = [line.strip() for line in out.splitlines() if line.strip()]
        if code == 0 and last and last[-1] == "ACCEPT":
            return "pass", ""
        return "fail", f"аудитор не принял программу (rc={code}): {tail(out)}"

    solve = d / "solve.py"
    if not solve.is_file():
        return "skip", "в папке нет solve.py — собери программу по guide.md"

    args = ["files/neuropet.ab"] if cid == "solar-05-neuropet" else []
    timeout = SOLAR_TIMEOUT if cid.startswith("solar-") else DEFAULT_TIMEOUT
    code, out = run([sys.executable, "-u", "solve.py", *args], d, timeout)

    if norm(want) in norm(out):
        return "pass", ""
    return "fail", f"rc={code}; хвост вывода: {tail(out)}"


def tail(text: str, limit: int = 800) -> str:
    lines = [line for line in text.strip().splitlines() if line.strip()]
    snippet = "\n".join(lines[-6:])
    if len(snippet) > limit:
        snippet = "…" + snippet[-limit:]
    return snippet or "<пусто>"


def main() -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, OSError):
            pass

    if not CATALOG.is_file():
        print(f"нет {CATALOG}", file=sys.stderr)
        return 2

    data = json.loads(CATALOG.read_text(encoding="utf-8"))
    ids = [c["id"] for c in data.get("challenges", [])]

    selected = sys.argv[1:]
    if selected:
        unknown = [cid for cid in selected if cid not in ids]
        if unknown:
            print(f"нет такого задания: {', '.join(unknown)}", file=sys.stderr)
            return 2
        ids = selected

    passed = failed = skipped = 0
    started = time.time()
    for cid in ids:
        status, detail = check(cid)
        if status == "pass":
            print(f"  ✅ {cid}")
            passed += 1
        elif status == "skip":
            print(f"  ⚠️  {cid} — пропущено: {detail}")
            skipped += 1
        else:
            print(f"  ❌ {cid}  {detail}")
            failed += 1

    print()
    print(f"Итого: ✅ {passed}  ❌ {failed}  ⚠️ пропущено {skipped}")
    if not selected:
        print(f"Время: {time.time() - started:.1f} с")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
