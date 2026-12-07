"""Human-friendly rendering of Active Directory attribute values for `cat`."""

from __future__ import annotations

import datetime
import struct
import uuid
from typing import Optional

FILETIME_ATTRS = {
    "accountexpires",
    "badpasswordtime",
    "lastlogoff",
    "lastlogon",
    "lastlogontimestamp",
    "lockouttime",
    "pwdlastset",
    "msds-lastsuccessfulinteractivelogontime",
    "msds-lastfailedinteractivelogontime",
    "msds-userpasswordexpirytimecomputed",
}

INTERVAL_ATTRS = {"maxpwdage", "minpwdage", "lockoutduration", "lockoutobservationwindow", "forcelogoff"}

SID_ATTRS = {"objectsid", "securityidentifier", "sidhistory", "tokengroups", "msds-allowedtoactonbehalfofotheridentity_sid"}

GUID_ATTRS = {
    "objectguid",
    "schemaidguid",
    "attributesecurityguid",
    "msexchmailboxguid",
    "invocationid",
    "rightsguid",
    "msds-generationid",
}

UAC_FLAGS = [
    (0x0001, "SCRIPT"),
    (0x0002, "ACCOUNTDISABLE"),
    (0x0008, "HOMEDIR_REQUIRED"),
    (0x0010, "LOCKOUT"),
    (0x0020, "PASSWD_NOTREQD"),
    (0x0040, "PASSWD_CANT_CHANGE"),
    (0x0080, "ENCRYPTED_TEXT_PWD_ALLOWED"),
    (0x0100, "TEMP_DUPLICATE_ACCOUNT"),
    (0x0200, "NORMAL_ACCOUNT"),
    (0x0800, "INTERDOMAIN_TRUST_ACCOUNT"),
    (0x1000, "WORKSTATION_TRUST_ACCOUNT"),
    (0x2000, "SERVER_TRUST_ACCOUNT"),
    (0x10000, "DONT_EXPIRE_PASSWORD"),
    (0x20000, "MNS_LOGON_ACCOUNT"),
    (0x40000, "SMARTCARD_REQUIRED"),
    (0x80000, "TRUSTED_FOR_DELEGATION"),
    (0x100000, "NOT_DELEGATED"),
    (0x200000, "USE_DES_KEY_ONLY"),
    (0x400000, "DONT_REQ_PREAUTH"),
    (0x800000, "PASSWORD_EXPIRED"),
    (0x1000000, "TRUSTED_TO_AUTH_FOR_DELEGATION"),
    (0x4000000, "PARTIAL_SECRETS_ACCOUNT"),
]

SAM_ACCOUNT_TYPES = {
    0x10000000: "GROUP_OBJECT",
    0x10000001: "NON_SECURITY_GROUP_OBJECT",
    0x20000000: "ALIAS_OBJECT",
    0x20000001: "NON_SECURITY_ALIAS_OBJECT",
    0x30000000: "USER_OBJECT",
    0x30000001: "MACHINE_ACCOUNT",
    0x30000002: "TRUST_ACCOUNT",
    0x40000000: "APP_BASIC_GROUP",
    0x40000001: "APP_QUERY_GROUP",
}

GROUP_TYPE_FLAGS = [
    (0x00000001, "SYSTEM"),
    (0x00000002, "GLOBAL"),
    (0x00000004, "DOMAIN_LOCAL"),
    (0x00000008, "UNIVERSAL"),
    (0x00000010, "APP_BASIC"),
    (0x00000020, "APP_QUERY"),
    (0x80000000, "SECURITY"),
]


def sid_to_str(raw: bytes) -> str:
    if len(raw) < 8:
        raise ValueError("short SID")
    revision = raw[0]
    count = raw[1]
    authority = int.from_bytes(raw[2:8], "big")
    subs = struct.unpack("<" + "I" * count, raw[8 : 8 + 4 * count])
    return "S-%d-%d" % (revision, authority) + "".join("-%d" % s for s in subs)


def str_to_sid(text: str) -> bytes:
    parts = text.upper().split("-")
    if len(parts) < 3 or parts[0] != "S":
        raise ValueError(f"not a SID: {text}")
    revision, authority = int(parts[1]), int(parts[2])
    subs = [int(p) for p in parts[3:]]
    return bytes([revision, len(subs)]) + authority.to_bytes(6, "big") + struct.pack("<" + "I" * len(subs), *subs)


def filetime_to_str(value: int) -> str:
    if value == 0:
        return "never"
    if value >= 0x7FFFFFFFFFFFFFFF:
        return "never expires"
    try:
        dt = datetime.datetime(1601, 1, 1, tzinfo=datetime.timezone.utc) + datetime.timedelta(microseconds=value // 10)
    except OverflowError:
        return "invalid"
    return dt.strftime("%Y-%m-%d %H:%M:%S UTC")


def interval_to_str(value: int) -> str:
    if value in (0, -0x8000000000000000):
        return "none"
    secs = abs(value) // 10_000_000
    days, rem = divmod(secs, 86400)
    hours, rem = divmod(rem, 3600)
    mins, secs = divmod(rem, 60)
    out = []
    if days:
        out.append(f"{days}d")
    if hours:
        out.append(f"{hours}h")
    if mins:
        out.append(f"{mins}m")
    if secs or not out:
        out.append(f"{secs}s")
    return " ".join(out)


def _flags(value: int, table) -> str:
    names = [name for bit, name in table if value & bit]
    return "|".join(names) if names else "0"


def render_value(attr: str, value: bytes) -> Optional[str]:
    """Return a friendly display string for known AD attributes, else None."""
    key = attr.lower()
    try:
        if key in SID_ATTRS:
            return sid_to_str(value)
        if key in GUID_ATTRS and len(value) == 16:
            return "{%s}" % uuid.UUID(bytes_le=value)
        if key in FILETIME_ATTRS:
            n = int(value)
            return f"{n}  # {filetime_to_str(n)}"
        if key in INTERVAL_ATTRS:
            n = int(value)
            return f"{n}  # {interval_to_str(n)}"
        if key in ("useraccountcontrol", "msds-user-account-control-computed"):
            n = int(value)
            return f"{n}  # {_flags(n, UAC_FLAGS)}"
        if key == "samaccounttype":
            n = int(value)
            return f"{n}  # {SAM_ACCOUNT_TYPES.get(n, 'unknown')}"
        if key == "grouptype":
            n = int(value) & 0xFFFFFFFF
            return f"{int(value)}  # {_flags(n, GROUP_TYPE_FLAGS)}"
    except (ValueError, struct.error):
        return None
    return None
