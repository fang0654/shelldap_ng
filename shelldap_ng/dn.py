"""Distinguished name helpers (RFC 4514 splitting / joining / comparison)."""

from __future__ import annotations


def split_dn(dn: str) -> list[str]:
    """Split a DN into its RDN strings, honouring backslash escapes and quotes.

    Multi-valued RDNs (joined with '+') are kept together as one RDN.
    """
    rdns: list[str] = []
    cur: list[str] = []
    i = 0
    in_quotes = False
    while i < len(dn):
        ch = dn[i]
        if ch == "\\" and i + 1 < len(dn):
            cur.append(dn[i : i + 2])
            i += 2
            continue
        if ch == '"':
            in_quotes = not in_quotes
        elif ch in ",;" and not in_quotes:
            rdns.append("".join(cur).strip())
            cur = []
            i += 1
            continue
        cur.append(ch)
        i += 1
    tail = "".join(cur).strip()
    if tail or rdns:
        rdns.append(tail)
    return [r for r in rdns if r]


def join_dn(rdns: list[str]) -> str:
    return ",".join(rdns)


def parent_dn(dn: str) -> str:
    return join_dn(split_dn(dn)[1:])


def rdn_of(dn: str) -> str:
    parts = split_dn(dn)
    return parts[0] if parts else ""


def rdn_value(rdn: str) -> str:
    """Return the (unescaped) value part of an RDN like 'CN=Foo\\, Bar'."""
    _, _, value = rdn.partition("=")
    return unescape_value(value)


def rdn_attr(rdn: str) -> str:
    return rdn.partition("=")[0].strip()


def escape_value(value: str) -> str:
    """Escape an attribute value for use inside a DN (RFC 4514)."""
    out = []
    for i, ch in enumerate(value):
        if ch in ',+"\\<>;=' or (ch == "#" and i == 0) or (ch == " " and i in (0, len(value) - 1)):
            out.append("\\" + ch)
        elif ch == "\x00":
            out.append("\\00")
        else:
            out.append(ch)
    return "".join(out)


def unescape_value(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] == '"':
        value = value[1:-1]
    out = bytearray()
    i = 0
    while i < len(value):
        ch = value[i]
        if ch == "\\" and i + 1 < len(value):
            nxt = value[i + 1 : i + 3]
            if len(nxt) == 2 and all(c in "0123456789abcdefABCDEF" for c in nxt):
                out.append(int(nxt, 16))
                i += 3
                continue
            out.extend(value[i + 1].encode())
            i += 2
            continue
        out.extend(ch.encode())
        i += 1
    return out.decode("utf-8", errors="replace")


def _normalize_rdn(rdn: str) -> str:
    parts = []
    for ava in rdn.split("+"):
        attr, _, val = ava.partition("=")
        parts.append(attr.strip().lower() + "=" + unescape_value(val).lower())
    return "+".join(sorted(parts))


def normalize_dn(dn: str) -> str:
    return ",".join(_normalize_rdn(r) for r in split_dn(dn))


def dn_equal(a: str, b: str) -> bool:
    return normalize_dn(a) == normalize_dn(b)


def is_descendant(dn: str, ancestor: str) -> bool:
    """True if dn is ancestor or lives beneath it."""
    d, a = split_dn(dn), split_dn(ancestor)
    if len(a) > len(d):
        return False
    if not a:
        return True
    return [_normalize_rdn(r) for r in d[len(d) - len(a) :]] == [_normalize_rdn(r) for r in a]


def relative_dn(dn: str, base: str) -> str:
    """Express dn relative to base when it lives beneath it; otherwise return dn."""
    if not base or not is_descendant(dn, base):
        return dn
    d = split_dn(dn)
    rel = d[: len(d) - len(split_dn(base))]
    return join_dn(rel) if rel else "."


def domain_to_base(domain: str) -> str:
    return ",".join("DC=" + escape_value(p) for p in domain.split(".") if p)


def looks_like_rdn(text: str) -> bool:
    attr = text.partition("=")[0]
    return "=" in text and attr.strip() != "" and all(c.isalnum() or c in "-." for c in attr.strip())
