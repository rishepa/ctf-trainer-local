#!/usr/bin/env python3
"""Мини-рендерер Markdown для веб-интерфейса тренажёра.

Поддерживает то, что реально встречается в task.md/guide.md/README.md:
заголовки, списки (с вложенностью), таблицы, блоки кода, цитаты,
горизонтальные линии, инлайн-код, **жирный**, *курсив*, ~~зачёркнутый~~, ссылки.

Никаких внешних зависимостей и никакого «сырого» HTML: всё экранируется,
поэтому файлы заданий не могут что-то внедрить в страницу.
"""
from __future__ import annotations

import html
import re

_FENCE_RE = re.compile(r"^(\s*)```([\w+-]*)\s*$")
_HEADING_RE = re.compile(r"^(#{1,6})\s+(.*?)\s*#*\s*$")
_HR_RE = re.compile(r"^\s*(?:-{3,}|\*{3,}|_{3,})\s*$")
_UL_RE = re.compile(r"^(\s*)[-*+]\s+(.*)$")
_OL_RE = re.compile(r"^(\s*)\d+[.)]\s+(.*)$")
_TABLE_SEP_RE = re.compile(
    r"^\s*\|?\s*:?-{2,}:?\s*(?:\|\s*:?-{2,}:?\s*)+\|?\s*$"
)
_FRONT_KEY_RE = re.compile(r"^[A-Za-z_][\w .-]*:\s*.*$")
_SLUG_STRIP_RE = re.compile(r"[^\w\u0400-\u04FF -]+")


def _slug(text: str) -> str:
    s = _SLUG_STRIP_RE.sub("", text).strip().lower()
    return re.sub(r"\s+", "-", s) or "section"


def _split_row(line: str) -> list[str]:
    line = line.strip()
    if line.startswith("|"):
        line = line[1:]
    if line.endswith("|"):
        line = line[:-1]
    return [c.strip() for c in line.split("|")]


def _is_block_start(lines: list[str], i: int) -> bool:
    line = lines[i]
    if not line.strip():
        return True
    if _FENCE_RE.match(line) or _HEADING_RE.match(line) or _HR_RE.match(line):
        return True
    if line.lstrip().startswith(">"):
        return True
    if _UL_RE.match(line) or _OL_RE.match(line):
        return True
    if "|" in line and i + 1 < len(lines) and _TABLE_SEP_RE.match(lines[i + 1]):
        return True
    return False


def _strip_front_matter(lines: list[str], i: int) -> int:
    """Пропускает YAML-подобный блок, окружённый --- (в т.ч. в середине файла)."""
    if i >= len(lines) or not _HR_RE.match(lines[i]):
        return i
    j = i + 1
    seen = 0
    while j < len(lines):
        if _HR_RE.match(lines[j]):
            return j + 1 if seen else i
        if not lines[j].strip():
            j += 1
            continue
        if not _FRONT_KEY_RE.match(lines[j]):
            return i
        seen += 1
        j += 1
    return i


def _inline(s: str) -> str:
    s = html.escape(s, quote=False)

    codes: list[str] = []

    def keep(m: re.Match[str]) -> str:
        codes.append(m.group(1))
        return f"\x00{len(codes) - 1}\x00"

    s = re.sub(r"`([^`]+)`", keep, s)

    def link(m: re.Match[str]) -> str:
        label, href = m.group(1), m.group(2)
        if href.startswith(("javascript:", "data:")):
            return label
        return (
            f'<a href="{href}" target="_blank" rel="noopener noreferrer">{label}</a>'
        )

    s = re.sub(r"!\[([^\]]*)\]\(([^)\s]+)\)", r'<img alt="\1" src="\2">', s)
    s = re.sub(r"\[([^\]]+)\]\(([^)\s]+)\)", link, s)
    s = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", s)
    s = re.sub(r"(?<![\w*])\*([^*\n]+)\*(?![\w*])", r"<em>\1</em>", s)
    s = re.sub(r"~~(.+?)~~", r"<del>\1</del>", s)
    s = re.sub(
        r"\x00(\d+)\x00", lambda m: f"<code>{codes[int(m.group(1))]}</code>", s
    )
    return s


def _render_list(lines: list[str], i: int) -> tuple[str, int]:
    items: list[tuple[int, bool, str]] = []  # (level, ordered, text)
    base_indent: int | None = None
    while i < len(lines):
        line = lines[i]
        if not line.strip():
            # пустая строка продолжает список, если дальше снова элемент
            if i + 1 < len(lines) and (
                _UL_RE.match(lines[i + 1]) or _OL_RE.match(lines[i + 1])
            ):
                i += 1
                continue
            break
        m = _UL_RE.match(line) or _OL_RE.match(line)
        if m:
            indent = len(m.group(1).replace("\t", "    "))
            if base_indent is None:
                base_indent = indent
            level = max(0, (indent - base_indent) // 2)
            ordered = bool(_OL_RE.match(line))
            items.append((min(level, 3), ordered, m.group(2)))
            i += 1
            continue
        if line.startswith((" ", "\t")) and items:
            # продолжение предыдущего пункта
            lvl, ordered, text = items[-1]
            items[-1] = (lvl, ordered, text + " " + line.strip())
            i += 1
            continue
        break

    out: list[str] = []
    stack: list[tuple[int, str]] = []
    for level, ordered, text in items:
        tag = "ol" if ordered else "ul"
        while stack and stack[-1][0] > level:
            out.append(f"</{stack.pop()[1]}>")
        if not stack or stack[-1][0] < level:
            out.append(f"<{tag}>")
            stack.append((level, tag))
        elif stack[-1][1] != tag:
            out.append(f"</{stack.pop()[1]}>")
            out.append(f"<{tag}>")
            stack.append((level, tag))
        out.append(f"<li>{_inline(text)}</li>")
    while stack:
        out.append(f"</{stack.pop()[1]}>")
    return "".join(out), i


def _render_table(lines: list[str], i: int) -> tuple[str, int]:
    header = _split_row(lines[i])
    sep = _split_row(lines[i + 1])
    aligns: list[str] = []
    for cell in sep:
        cell = cell.strip()
        if cell.startswith(":") and cell.endswith(":"):
            aligns.append("center")
        elif cell.endswith(":"):
            aligns.append("right")
        else:
            aligns.append("left")
    i += 2
    rows: list[list[str]] = []
    while i < len(lines) and "|" in lines[i] and lines[i].strip():
        rows.append(_split_row(lines[i]))
        i += 1

    def cell(tag: str, text: str, idx: int) -> str:
        align = aligns[idx] if idx < len(aligns) else "left"
        return f'<{tag} style="text-align:{align}">{_inline(text)}</{tag}>'

    out = ["<div class=\"table-wrap\"><table><thead><tr>"]
    out += [cell("th", c, idx) for idx, c in enumerate(header)]
    out.append("</tr></thead><tbody>")
    for row in rows:
        out.append("<tr>")
        out += [cell("td", c, idx) for idx, c in enumerate(row)]
        out.append("</tr>")
    out.append("</tbody></table></div>")
    return "".join(out), i


def render(text: str) -> str:
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    out: list[str] = []
    i, n = 0, len(lines)

    while i < n:
        line = lines[i]
        if not line.strip():
            i += 1
            continue

        # YAML/front-matter
        if _HR_RE.match(line):
            nxt = _strip_front_matter(lines, i)
            if nxt != i:
                i = nxt
                continue

        # блок кода
        m = _FENCE_RE.match(line)
        if m:
            lang = m.group(2) or ""
            i += 1
            buf: list[str] = []
            while i < n and not _FENCE_RE.match(lines[i]):
                buf.append(lines[i])
                i += 1
            i += 1  # закрывающий ```
            cls = f' class="language-{html.escape(lang, quote=True)}"' if lang else ""
            out.append(
                '<div class="code-block"><button class="copy-btn" type="button" '
                'title="Скопировать">копировать</button>'
                f"<pre><code{cls}>{html.escape(chr(10).join(buf))}</code></pre></div>"
            )
            continue

        # заголовок
        m = _HEADING_RE.match(line)
        if m:
            lvl = len(m.group(1))
            title = m.group(2)
            out.append(
                f'<h{lvl} id="{_slug(title)}">{_inline(title)}</h{lvl}>'
            )
            i += 1
            continue

        # таблица
        if "|" in line and i + 1 < n and _TABLE_SEP_RE.match(lines[i + 1]):
            chunk, i = _render_table(lines, i)
            out.append(chunk)
            continue

        # горизонтальная линия
        if _HR_RE.match(line):
            out.append("<hr>")
            i += 1
            continue

        # цитата
        if line.lstrip().startswith(">"):
            buf = []
            while i < n and (lines[i].lstrip().startswith(">") or not lines[i].strip()):
                if lines[i].lstrip().startswith(">"):
                    buf.append(re.sub(r"^\s*>\s?", "", lines[i]))
                else:
                    buf.append("")
                i += 1
            out.append(f"<blockquote>{render(chr(10).join(buf))}</blockquote>")
            continue

        # списки
        if _UL_RE.match(line) or _OL_RE.match(line):
            chunk, i = _render_list(lines, i)
            out.append(chunk)
            continue

        # параграф
        buf = []
        while i < n and not _is_block_start(lines, i):
            buf.append(lines[i].strip())
            i += 1
        if buf:
            # строки вида «**Поле:** значение» переносим построчно — так читается
            # блок метаданных в task.md; обычный текст склеиваем в абзац.
            soft = len(buf) > 1 and all(
                re.match(r"^\*\*[^*]+:\*\*", ln) for ln in buf
            )
            if soft:
                out.append("<p>" + "<br>".join(_inline(ln) for ln in buf) + "</p>")
            else:
                out.append(f"<p>{_inline(' '.join(buf))}</p>")
        else:  # защита от зацикливания
            i += 1

    return "\n".join(out)
