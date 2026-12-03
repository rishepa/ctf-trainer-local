#!/usr/bin/env python3
r"""Локальный веб-интерфейс CTF-тренажёра.

Запуск:
    python3 web/server.py            # Linux / macOS, http://127.0.0.1:8765
    python web\server.py             # Windows, то же самое
    python3 web/server.py --port 9000 --no-open

Только стандартная библиотека Python — ничего ставить не нужно.
Флаги по API не отдаются, пока задание не решено или пользователь явно
не запросил спойлер (кнопка «Показать гайд»).
"""
from __future__ import annotations

import argparse
import json
import mimetypes
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import webbrowser
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote, urlparse

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
CH = ROOT / "challenges"
CATALOG = ROOT / "challenges.json"
PROGRESS = HERE / "progress.json"
STATIC = HERE / "static"

sys.path.insert(0, str(HERE))
import markdown as md  # noqa: E402  (локальный модуль)

LOCK = threading.Lock()
VERIFY_TIMEOUT = 900

_EXTRA_RE = re.compile(r"^(?:solve[^/]*|verify[^/]*|route\.txt)$")


# --------------------------------------------------------------------------- #
#  Каталог и прогресс
# --------------------------------------------------------------------------- #
def load_catalog() -> dict:
    with open(CATALOG, encoding="utf-8") as fh:
        return json.load(fh)


def load_progress() -> dict:
    try:
        with open(PROGRESS, encoding="utf-8") as fh:
            data = json.load(fh)
        if isinstance(data, dict) and isinstance(data.get("solved"), dict):
            return data
    except (FileNotFoundError, json.JSONDecodeError, OSError):
        pass
    return {"solved": {}}


def save_progress(data: dict) -> None:
    tmp = PROGRESS.with_suffix(".json.tmp")
    tmp.write_text(
        json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    # На Windows антивирус может ненадолго удерживать файл — повторяем замену.
    for attempt in range(5):
        try:
            tmp.replace(PROGRESS)
            return
        except PermissionError:
            if attempt == 4:
                raise
            time.sleep(0.05)


def is_inside(child: Path, parent: Path) -> bool:
    try:
        child.relative_to(parent)
        return True
    except ValueError:
        return False


def child_env() -> dict:
    env = os.environ.copy()
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    return env


def decode_output(data: bytes) -> str:
    return data.decode("utf-8", "replace")


def configure_stdio() -> None:
    """Чтобы кириллица и эмодзи не роняли консоль Windows."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, OSError, ValueError):
            pass


def challenge_dir(cid: str) -> Path | None:
    if not cid or "/" in cid or "\\" in cid or cid.startswith("."):
        return None
    d = CH / cid
    return d if d.is_dir() and is_inside(d.resolve(), CH.resolve()) else None


def read_flag(cid: str) -> str:
    d = challenge_dir(cid)
    if not d:
        return ""
    f = d / "flag.txt"
    try:
        return f.read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def norm_flag(value: str) -> str:
    return "".join(value.split())


def solved_map() -> dict:
    return load_progress().get("solved", {})


def human_size(num: int) -> str:
    for unit in ("Б", "КБ", "МБ", "ГБ"):
        if num < 1024 or unit == "ГБ":
            return f"{num:.0f} {unit}" if unit == "Б" else f"{num:.1f} {unit}"
        num /= 1024.0
    return f"{num:.1f} ГБ"


def challenge_files(cid: str) -> list[dict]:
    d = challenge_dir(cid)
    if not d:
        return []
    base = d / "files"
    if not base.is_dir():
        return []
    items = []
    for p in sorted(base.rglob("*")):
        if not p.is_file() or "__pycache__" in p.parts or p.name.startswith("."):
            continue
        rel = p.relative_to(base).as_posix()
        ext = p.suffix.lower().lstrip(".")
        items.append(
            {
                "path": rel,
                "name": p.name,
                "size": p.stat().st_size,
                "size_human": human_size(p.stat().st_size),
                "ext": ext,
                "url": f"/api/files/{cid}/{rel}",
                "preview_url": f"/api/files/{cid}/{rel}?inline=1",
                "previewable": ext
                in {"wav", "mp3", "ogg", "png", "jpg", "jpeg", "gif", "webp", "pdf", "txt", "log", "json", "csv"},
            }
        )
    return items


def solve_files(cid: str) -> list[dict]:
    d = challenge_dir(cid)
    if not d:
        return []
    out = []
    for p in sorted(d.iterdir()):
        if not p.is_file() or not _EXTRA_RE.match(p.name):
            continue
        out.append(
            {
                "name": p.name,
                "size": p.stat().st_size,
                "size_human": human_size(p.stat().st_size),
                "url": f"/api/extra/{cid}/{p.name}",
            }
        )
    return out


def challenge_payload(c: dict, solved: dict) -> dict:
    cid = c["id"]
    d = challenge_dir(cid)
    return {
        "id": cid,
        "title": c.get("title", cid),
        "event": c.get("event", ""),
        "category": c.get("category", ""),
        "points": c.get("points"),
        "flag_format": c.get("flag_format", ""),
        "local": bool(c.get("local")),
        "solved": cid in solved,
        "solved_at": solved.get(cid),
        "has_task": bool(d and (d / "task.md").is_file()),
        "has_guide": bool(d and (d / "guide.md").is_file()),
    }


def state_payload() -> dict:
    data = load_catalog()
    solved = solved_map()
    items = []
    events: dict[str, dict] = {}
    for c in data.get("challenges", []):
        p = challenge_payload(c, solved)
        items.append(p)
        ev = events.setdefault(
            p["event"] or "Без события", {"total": 0, "solved": 0}
        )
        ev["total"] += 1
        ev["solved"] += int(p["solved"])
    return {
        "stats": {
            "total": len(items),
            "solved": sum(1 for x in items if x["solved"]),
            "events": events,
        },
        "challenges": items,
        "excluded": data.get("excluded", []),
        "generated": data.get("generated", ""),
    }


# --------------------------------------------------------------------------- #
#  HTTP
# --------------------------------------------------------------------------- #
class Handler(BaseHTTPRequestHandler):
    server_version = "CTFTrainer/1.0"
    protocol_version = "HTTP/1.1"

    # ---------- helpers ----------
    def _send(self, code: int, body: bytes, ctype: str, extra: dict | None = None) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def json(self, obj, code: int = 200) -> None:
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self._send(code, body, "application/json; charset=utf-8")

    def error_json(self, message: str, code: int = 400) -> None:
        self.json({"error": message}, code)

    def body_json(self) -> dict:
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            return {}
        if length <= 0 or length > 1_000_000:
            return {}
        try:
            return json.loads(self.rfile.read(length).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return {}

    def log_message(self, fmt: str, *args) -> None:
        sys.stderr.write(
            f"[{datetime.now():%H:%M:%S}] {self.address_string()} {fmt % args}\n"
        )

    # ---------- routing ----------
    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        path = unquote(parsed.path)
        query = parsed.query
        try:
            if path in ("/", "/index.html"):
                return self.serve_static("index.html")
            if path.startswith("/static/"):
                return self.serve_static(path[len("/static/"):])
            if path == "/api/state":
                return self.json(state_payload())
            if path == "/api/about":
                return self.about()
            m = re.fullmatch(r"/api/challenge/([^/]+)", path)
            if m:
                return self.challenge_detail(m.group(1))
            m = re.fullmatch(r"/api/files/([^/]+)/(.+)", path)
            if m:
                return self.serve_task_file(m.group(1), m.group(2), inline="inline=1" in query)
            m = re.fullmatch(r"/api/extra/([^/]+)/([^/]+)", path)
            if m:
                return self.serve_extra(m.group(1), m.group(2))
            return self.error_json("not found", 404)
        except BrokenPipeError:
            pass
        except Exception as exc:  # pragma: no cover - защитная сетка
            sys.stderr.write(f"ERROR {exc!r}\n")
            self.error_json(f"internal error: {exc}", 500)

    def do_HEAD(self) -> None:  # noqa: N802
        self.do_GET()

    def do_POST(self) -> None:  # noqa: N802
        path = urlparse(self.path).path
        try:
            if path == "/api/check":
                return self.check()
            if path == "/api/reveal":
                return self.reveal()
            if path == "/api/verify":
                return self.verify()
            if path == "/api/reset":
                return self.reset()
            return self.error_json("not found", 404)
        except BrokenPipeError:
            pass
        except Exception as exc:  # pragma: no cover
            sys.stderr.write(f"ERROR {exc!r}\n")
            self.error_json(f"internal error: {exc}", 500)

    # ---------- endpoints ----------
    def about(self) -> None:
        try:
            text = (ROOT / "README.md").read_text(encoding="utf-8")
        except OSError:
            text = "# Тренажёр\n\nREADME.md не найден."
        self.json({"html": md.render(text)})

    def challenge_detail(self, cid: str) -> None:
        d = challenge_dir(cid)
        if not d:
            return self.error_json("нет такого задания", 404)
        data = load_catalog()
        meta = next((c for c in data.get("challenges", []) if c["id"] == cid), None)
        if not meta:
            return self.error_json("нет такого задания", 404)
        payload = challenge_payload(meta, solved_map())
        task_file = d / "task.md"
        try:
            task_text = task_file.read_text(encoding="utf-8")
        except OSError:
            task_text = f"# {payload['title']}\n\nФайл `task.md` отсутствует."
        payload["task_html"] = md.render(task_text)
        payload["files"] = challenge_files(cid)
        payload["files_total"] = human_size(
            sum(f["size"] for f in payload["files"])
        )
        self.json(payload)

    def check(self) -> None:
        body = self.body_json()
        cid = str(body.get("id") or "")
        given = str(body.get("flag") or "")
        if not challenge_dir(cid):
            return self.error_json("нет такого задания", 404)
        want = read_flag(cid)
        if not want:
            return self.error_json("у задания нет flag.txt", 500)
        if norm_flag(given) and norm_flag(given) == norm_flag(want):
            with LOCK:
                progress = load_progress()
                first = cid not in progress["solved"]
                if first:
                    progress["solved"][cid] = datetime.now().isoformat(timespec="seconds")
                    save_progress(progress)
            return self.json({"ok": True, "first": first})
        hint = ""
        if given.strip():
            fmt = next(
                (c.get("flag_format", "") for c in load_catalog().get("challenges", []) if c["id"] == cid),
                "",
            )
            if fmt:
                hint = f"Ожидается формат: {fmt}"
        return self.json({"ok": False, "hint": hint})

    def reveal(self) -> None:
        body = self.body_json()
        cid = str(body.get("id") or "")
        d = challenge_dir(cid)
        if not d:
            return self.error_json("нет такого задания", 404)
        if body.get("confirm") is not True:
            return self.error_json("нужно подтвердить, что это спойлер", 400)
        guide_file = d / "guide.md"
        guide_html = None
        if guide_file.is_file():
            guide_html = md.render(guide_file.read_text(encoding="utf-8"))
        self.json(
            {
                "guide_html": guide_html,
                "flag": read_flag(cid),
                "solved": cid in solved_map(),
                "solves": solve_files(cid),
            }
        )

    def verify(self) -> None:
        body = self.body_json()
        cid = str(body.get("id") or "")
        if not challenge_dir(cid):
            return self.error_json("нет такого задания", 404)
        script = ROOT / "verify.py"
        if not script.is_file():
            return self.error_json("verify.py не найден", 500)
        started = time.time()
        creationflags = 0
        if os.name == "nt":
            creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        try:
            proc = subprocess.run(
                [sys.executable, "-u", str(script), cid],
                cwd=str(ROOT),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=VERIFY_TIMEOUT,
                env=child_env(),
                creationflags=creationflags,
            )
            out = (decode_output(proc.stdout) + decode_output(proc.stderr)).strip()
            code = proc.returncode
        except subprocess.TimeoutExpired:
            out = f"⏱ проверка не уложилась в {VERIFY_TIMEOUT} с"
            code = 124
        except OSError as exc:
            out = f"не удалось запустить verify.py: {exc}"
            code = 127
        self.json(
            {
                "code": code,
                "output": out,
                "seconds": round(time.time() - started, 1),
            }
        )

    def reset(self) -> None:
        body = self.body_json()
        cid = body.get("id")
        with LOCK:
            progress = load_progress()
            if cid:
                progress["solved"].pop(str(cid), None)
            else:
                progress["solved"] = {}
            save_progress(progress)
        self.json({"ok": True, "solved": solved_map()})

    # ---------- файлы ----------
    def serve_static(self, name: str) -> None:
        safe = (STATIC / name).resolve()
        if not is_inside(safe, STATIC.resolve()) or not safe.is_file():
            return self.error_json("not found", 404)
        ctype = mimetypes.guess_type(str(safe))[0] or "application/octet-stream"
        if ctype.startswith("text/") or ctype in {"application/javascript", "application/json"}:
            ctype += "; charset=utf-8"
        self._send(200, safe.read_bytes(), ctype)

    def serve_task_file(self, cid: str, rel: str, inline: bool = False) -> None:
        d = challenge_dir(cid)
        if not d:
            return self.error_json("нет такого задания", 404)
        base = (d / "files").resolve()
        target = (base / rel).resolve()
        if not is_inside(target, base) or not target.is_file():
            return self.error_json("файл не найден", 404)
        self.stream_file(target, inline)

    def serve_extra(self, cid: str, name: str) -> None:
        d = challenge_dir(cid)
        if not d or not _EXTRA_RE.match(name):
            return self.error_json("файл не найден", 404)
        target = (d / name).resolve()
        if target.parent != d.resolve() or not target.is_file():
            return self.error_json("файл не найден", 404)
        self.stream_file(target, inline=False)

    def stream_file(self, target: Path, inline: bool) -> None:
        ctype = mimetypes.guess_type(str(target))[0] or "application/octet-stream"
        if ctype.startswith("text/") and "charset" not in ctype:
            ctype += "; charset=utf-8"
        mode = "inline" if inline else "attachment"
        plain = target.name.replace('"', "").replace("\\", "")
        disposition = (
            f'{mode}; filename="{plain}"; filename*=UTF-8\'\'{_urlquote(target.name)}'
        )
        size = target.stat().st_size
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(size))
        self.send_header("Content-Disposition", disposition)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        if self.command == "HEAD":
            return
        with open(target, "rb") as fh:
            shutil.copyfileobj(fh, self.wfile, 1024 * 256)


def _urlquote(value: str) -> str:
    from urllib.parse import quote

    return quote(value, safe="")


def main() -> int:
    configure_stdio()
    ap = argparse.ArgumentParser(description="Веб-интерфейс CTF-тренажёра")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--no-open", action="store_true", help="не открывать браузер")
    args = ap.parse_args()

    if not CATALOG.is_file():
        print(f"нет {CATALOG}", file=sys.stderr)
        return 1

    port = args.port
    httpd = None
    for candidate in range(port, port + 20):
        try:
            httpd = ThreadingHTTPServer((args.host, candidate), Handler)
            port = candidate
            break
        except OSError:
            continue
    if httpd is None:
        print("не удалось занять порт", file=sys.stderr)
        return 1

    url = f"http://{args.host}:{port}/"
    print(f"CTF-тренажёр: {url}")
    print("Остановить: Ctrl+C")
    if not args.no_open:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nостановлено")
    finally:
        httpd.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
