# Квест с базами данных — райтап

**Флаг:** `OlympPSUTI{db_qu3st_m4ster_7k2f}`

## 1. Схема базы

```bash
cd challenges/olymp-04-portal-db
sqlite3 files/portal.db '.schema'
```

В базе четыре таблицы:

| Таблица | Поля |
|---|---|
| `departments` | `id`, `name` |
| `employees` | `id`, `full_name`, `dept_id`, `salary`, `badge` |
| `accounts` | `id`, `employee_id`, `login`, `pwd_hash`, `is_active` |
| `audit_log` | `id`, `ts`, `actor`, `action` |

## 2. Сотрудники и отделы

```sql
SELECT e.full_name, d.name, e.salary
FROM employees e JOIN departments d ON d.id = e.dept_id;
```

```text
Ivan Petrov | IT | 180000
Maria Smirnova | HR | 120000
Oleg Kim | Security | 210000
```

Пропуск сотрудника с `id = 3`:

```sql
SELECT badge FROM employees WHERE id = 3;
-- B-777
```

## 3. Учётные записи

```sql
SELECT id, employee_id, login, pwd_hash, is_active FROM accounts;
```

Деактивированная запись — `o.kim` (`is_active = 0`). Удалять её из базы нельзя: она нужна для аудита, сохранения ссылочной целостности и предотвращения повторного использования логина.

## 4. Восстановление паролей

Хеши — SHA-256. Перебираем `files/wordlist.txt`:

```bash
python3 solve.py
```

Скрипт находит:

```text
i.petrov: password
m.smirnova: 123456
```

## 5. Флаг из журнала аудита

```sql
SELECT * FROM audit_log;
```

```text
1 | 2026-11-17 18:38:54 | admin  | grant o.kim badge B-777
2 | 2026-11-17 18:38:54 | hr_bot | mass export salaries
3 | 2026-11-17 18:38:54 | admin  | OlympPSUTI{db_qu3st_m4ster_7k2f}
```

```text
OlympPSUTI{db_qu3st_m4ster_7k2f}
```

## Проверка

Из корня тренажёра:

```bash
./verify.sh olymp-04-portal-db
```
