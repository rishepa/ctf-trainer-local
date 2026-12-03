#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Решение задания «Квест с базами данных».

Читает SQLite-базу из files/portal.db, восстанавливает пароли по словарю
и достаёт флаг из журнала аудита.
"""
from __future__ import annotations

import hashlib
import re
import sqlite3
from pathlib import Path

HERE = Path(__file__).resolve().parent
DB = HERE / "files" / "portal.db"
WORDLIST = HERE / "files" / "wordlist.txt"


def main() -> None:
    con = sqlite3.connect(f"file:{DB}?mode=ro", uri=True)

    tables = {r[0] for r in con.execute(
        "SELECT name FROM sqlite_master WHERE type='table'"
    )}
    expected = {"departments", "employees", "accounts", "audit_log"}
    if not expected <= tables:
        raise SystemExit(f"в базе нет таблиц: {sorted(expected - tables)}")

    employees = con.execute(
        "SELECT e.full_name, d.name, e.salary, e.badge "
        "FROM employees e JOIN departments d ON d.id = e.dept_id "
        "ORDER BY e.id"
    ).fetchall()
    print("Сотрудники:")
    for name, dept, salary, badge in employees:
        print(f"  {name} | {dept} | {salary} | {badge}")

    accounts = con.execute(
        "SELECT login, pwd_hash, is_active FROM accounts ORDER BY id"
    ).fetchall()
    wanted = {h: login for login, h, _ in accounts}

    found: dict[str, str] = {}
    for line in WORDLIST.read_text(encoding="utf-8").splitlines():
        word = line.strip()
        if not word:
            continue
        digest = hashlib.sha256(word.encode()).hexdigest()
        if digest in wanted:
            found[wanted[digest]] = word
            print(f"Пароль {wanted[digest]}: {word}")

    if "i.petrov" not in found:
        raise SystemExit("не удалось восстановить пароль i.petrov")

    print("\nЖурнал аудита:")
    flag = None
    for row in con.execute("SELECT id, ts, actor, action FROM audit_log ORDER BY id"):
        print("  " + " | ".join(str(x) for x in row))
        match = re.search(r"OlympPSUTI\{[^}]+\}", row[3] or "")
        if match:
            flag = match.group(0)

    con.close()

    if not flag:
        raise SystemExit("флаг в audit_log не найден")
    print(f"\nФлаг: {flag}")


if __name__ == "__main__":
    main()
