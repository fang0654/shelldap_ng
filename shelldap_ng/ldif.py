"""Minimal LDIF (RFC 2849) reading and writing for entries."""

from __future__ import annotations

import base64
from typing import Callable, Iterable, Optional

Attrs = "dict[str, list[bytes]]"


def _needs_base64(value: bytes) -> bool:
    if not value:
        return False
    try:
        text = value.decode("utf-8")
    except UnicodeDecodeError:
        return True
    if text[0] in " :<" or text[-1] == " ":
        return True
    return any(ord(c) < 32 or ord(c) == 127 for c in text)


def format_line(attr: str, value: bytes, wrap: int = 0) -> str:
    if _needs_base64(value):
        line = f"{attr}:: {base64.b64encode(value).decode('ascii')}"
    else:
        line = f"{attr}: {value.decode('utf-8')}"
    if wrap and len(line) > wrap:
        chunks = [line[:wrap]]
        rest = line[wrap:]
        while rest:
            chunks.append(" " + rest[: wrap - 1])
            rest = rest[wrap - 1 :]
        line = "\n".join(chunks)
    return line


def format_entry(
    dn: str,
    attrs: "dict[str, list[bytes]]",
    wrap: int = 0,
    render: Optional[Callable[[str, bytes], Optional[str]]] = None,
) -> str:
    """Render one entry as LDIF.

    render(attr, value) may return a display string to use instead of the raw
    value (used for decoding AD binary attributes on `cat`); return None to
    fall back to normal LDIF encoding.
    """
    lines = [format_line("dn", dn.encode("utf-8"), wrap)]
    for attr, values in attrs.items():
        for value in values:
            shown = render(attr, value) if render else None
            if shown is not None:
                lines.append(f"{attr}: {shown}")
            else:
                lines.append(format_line(attr, value, wrap))
    return "\n".join(lines) + "\n"


class LDIFError(ValueError):
    pass


def _unfold(text: str) -> Iterable[tuple[int, str]]:
    logical: Optional[str] = None
    start = 0
    for lineno, raw in enumerate(text.splitlines(), 1):
        if raw.startswith(" ") and logical is not None:
            logical += raw[1:]
            continue
        if logical is not None:
            yield start, logical
        logical, start = raw, lineno
    if logical is not None:
        yield start, logical


def parse_entries(text: str) -> "list[tuple[str, dict[str, list[bytes]]]]":
    """Parse LDIF content records into [(dn, {attr: [values]})]."""
    entries: list[tuple[str, dict[str, list[bytes]]]] = []
    dn: Optional[str] = None
    attrs: dict[str, list[bytes]] = {}

    def flush():
        nonlocal dn, attrs
        if dn is not None:
            entries.append((dn, attrs))
        dn, attrs = None, {}

    for lineno, line in _unfold(text):
        if not line.strip():
            flush()
            continue
        if line.startswith("#"):
            continue
        if line.lower().startswith("version:") and dn is None and not entries:
            continue
        if ":" not in line:
            raise LDIFError(f"line {lineno}: expected 'attribute: value', got {line!r}")
        attr, _, rest = line.partition(":")
        attr = attr.strip()
        if rest.startswith(":"):
            try:
                value = base64.b64decode(rest[1:].strip(), validate=True)
            except Exception as exc:  # binascii.Error
                raise LDIFError(f"line {lineno}: bad base64 for {attr}: {exc}") from None
        elif rest.startswith("<"):
            raise LDIFError(f"line {lineno}: URL values are not supported")
        else:
            value = rest[1:].encode("utf-8") if rest.startswith(" ") else rest.encode("utf-8")
        if attr.lower() == "dn":
            if dn is not None:
                flush()
            dn = value.decode("utf-8")
            continue
        if dn is None:
            raise LDIFError(f"line {lineno}: attribute before 'dn:' line")
        # Keep the first spelling of an attribute name, merge case-insensitively.
        for existing in attrs:
            if existing.lower() == attr.lower():
                attr = existing
                break
        attrs.setdefault(attr, []).append(value)
    flush()
    return entries


def diff_attrs(
    old: "dict[str, list[bytes]]", new: "dict[str, list[bytes]]"
) -> "list[tuple[str, str, list[bytes]]]":
    """Compute modifications turning old into new.

    Returns [(op, attr, values)] with op in {'replace', 'delete', 'add',
    'delete-values'}. Multi-valued attributes are changed with add/delete of
    individual values so large groups are not rewritten wholesale.
    """
    old_l = {k.lower(): (k, v) for k, v in old.items()}
    new_l = {k.lower(): (k, v) for k, v in new.items()}
    changes: list[tuple[str, str, list[bytes]]] = []
    for key, (name, old_vals) in old_l.items():
        if key not in new_l:
            changes.append(("delete", name, []))
    for key, (name, new_vals) in new_l.items():
        if key not in old_l:
            changes.append(("add", name, list(new_vals)))
            continue
        old_vals = old_l[key][1]
        if old_vals == new_vals or set(old_vals) == set(new_vals):
            continue
        if len(old_vals) <= 1 or len(new_vals) <= 1:
            changes.append(("replace", name, list(new_vals)))
            continue
        removed = [v for v in old_vals if v not in new_vals]
        added = [v for v in new_vals if v not in old_vals]
        if removed:
            changes.append(("delete-values", name, removed))
        if added:
            changes.append(("add", name, added))
    return changes
