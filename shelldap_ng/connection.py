"""Thin wrapper over impacket's LDAPConnection."""

from __future__ import annotations

import sys
from dataclasses import dataclass, field
from typing import Iterator, Optional

from impacket.ldap import ldap as ildap
from impacket.ldap import ldapasn1

from shelldap_ng.dn import domain_to_base

SCOPE_BASE = "baseObject"
SCOPE_ONE = "singleLevel"
SCOPE_SUB = "wholeSubtree"

LDAPError = ildap.LDAPSessionError


@dataclass
class Entry:
    dn: str
    attrs: "dict[str, list[bytes]]" = field(default_factory=dict)

    def get(self, attr: str) -> "list[bytes]":
        for k, v in self.attrs.items():
            if k.lower() == attr.lower():
                return v
        return []

    def first(self, attr: str, default: str = "") -> str:
        vals = self.get(attr)
        return vals[0].decode("utf-8", errors="replace") if vals else default


def _to_entry(item) -> Optional[Entry]:
    try:
        name = item["objectName"]
    except Exception:  # SearchResultReference (referral) - skip
        return None
    attrs: dict[str, list[bytes]] = {}
    for attribute in item["attributes"]:
        attrs[str(attribute["type"])] = [bytes(v.asOctets()) for v in attribute["vals"]]
    return Entry(str(name), attrs)


class Directory:
    def __init__(
        self,
        domain: str,
        username: str = "",
        password: str = "",
        server: Optional[str] = None,
        dc_ip: Optional[str] = None,
        base: Optional[str] = None,
        ldaps: bool = False,
        lmhash: str = "",
        nthash: str = "",
        kerberos: bool = False,
        aes_key: str = "",
        simple: bool = False,
        page_size: int = 500,
    ):
        self.domain = domain
        self.username = username
        self.server = server or domain
        self.page_size = page_size
        scheme = "ldaps" if ldaps else "ldap"
        url = f"{scheme}://{self.server}"
        anonymous = not username and not kerberos
        # impacket can only seal NTLM (SASL) and Kerberos sessions; asking it
        # to sign a simple or anonymous bind makes every request fail.
        signing = not (simple or anonymous)
        self.conn = ildap.LDAPConnection(url, base or "", dc_ip, signing=signing)
        if anonymous:
            pass  # unauthenticated: just start sending requests
        elif kerberos:
            self.conn.kerberosLogin(
                username, password, domain, lmhash, nthash, aes_key, kdcHost=dc_ip or None
            )
        else:
            # impacket rewrites a simple-bind name as user@domain; send DNs
            # (cn=admin,dc=...) and already-qualified names untouched.
            bind_domain = domain
            if simple and any(c in username for c in "=@\\"):
                bind_domain = ""
            self.conn.login(
                username, password, bind_domain, lmhash, nthash,
                authenticationChoice="simple" if simple else "sasl",
            )
        self.root_dse = self.read_root_dse()
        self.base = base or self.root_dse.first("defaultNamingContext") or domain_to_base(domain)
        self.is_ad = bool(self.root_dse.get("forestFunctionality")) or any(
            v == b"1.2.840.113556.1.4.800" for v in self.root_dse.get("supportedCapabilities")
        )

    # -- reading ----------------------------------------------------------

    def read_root_dse(self) -> Entry:
        try:
            for e in self.search("", "(objectClass=*)", scope=SCOPE_BASE, attrs=["*", "+"], paged=False):
                return e
        except LDAPError:
            pass
        return Entry("")

    def iter_search(
        self,
        base: str,
        flt: str = "(objectClass=*)",
        scope: str = SCOPE_SUB,
        attrs: Optional[list[str]] = None,
        paged: bool = True,
        size_limit: int = 0,
    ) -> Iterator[Entry]:
        controls = []
        if paged and self.page_size:
            controls.append(ldapasn1.SimplePagedResultsControl(criticality=False, size=self.page_size))
        if attrs and any(a.lower() == "ntsecuritydescriptor" for a in attrs):
            controls.append(ldapasn1.SDFlagsControl(criticality=True, flags=0x07))
        request = ldapasn1.SearchRequest()
        request["baseObject"] = base
        request["scope"] = ldapasn1.Scope(scope)
        request["derefAliases"] = ldapasn1.DerefAliases("neverDerefAliases")
        request["sizeLimit"] = size_limit
        request["timeLimit"] = 0
        request["typesOnly"] = False
        request["filter"] = self.conn._parseFilter(flt)
        request["attributes"].setComponents(*(attrs or []))

        # Not impacket's search(): it re-sends the request whenever a TCP read
        # ends before SearchResultDone, which leaves stray replies on the wire
        # for the next request. Keep reading until Done instead.
        while True:
            results: list[Entry] = []
            self.conn.send(request, controls or None)
            done_msg = None
            while done_msg is None:
                for message in self.conn.recv():
                    op = message["protocolOp"].getComponent()
                    if op.isSameTypeWith(ldapasn1.SearchResultDone()):
                        done_msg = message
                    else:
                        entry = _to_entry(op)
                        if entry is not None:
                            results.append(entry)
            done = done_msg["protocolOp"].getComponent()
            code = int(done["resultCode"])
            yield from results
            if code == 4:  # sizeLimitExceeded: return what we got
                print(f"warning: size limit exceeded, results truncated", file=sys.stderr)
                return
            if code != 0:
                raise ildap.LDAPSearchError(
                    error=code,
                    errorString=f"{done['resultCode'].prettyPrint()}: {done['diagnosticMessage']}",
                )
            if self.conn._handleControls(controls or None, done_msg["controls"]):
                return

    def search(self, *args, **kwargs) -> list[Entry]:
        return list(self.iter_search(*args, **kwargs))

    def read(self, dn: str, attrs: Optional[list[str]] = None) -> Optional[Entry]:
        try:
            res = self.search(dn, "(objectClass=*)", scope=SCOPE_BASE, attrs=attrs, paged=False)
        except LDAPError as exc:
            if exc.getErrorCode() == 32:  # noSuchObject
                return None
            raise
        return res[0] if res else None

    def exists(self, dn: str) -> bool:
        return self.read(dn, ["1.1"]) is not None

    def children(self, dn: str, attrs: Optional[list[str]] = None, flt: str = "(objectClass=*)") -> list[Entry]:
        return self.search(dn, flt, scope=SCOPE_ONE, attrs=attrs or ["objectClass"])

    # -- writing ----------------------------------------------------------

    def add(self, dn: str, attrs: "dict[str, list[bytes]]") -> None:
        attrs = dict(attrs)
        object_class = None
        for k in list(attrs):
            if k.lower() == "objectclass":
                object_class = attrs.pop(k)
        if not object_class:
            raise ValueError("an objectClass is required to add an entry")
        self.conn.add(dn, object_class, attrs)

    def modify(self, dn: str, changes: "list[tuple[str, str, list[bytes]]]") -> None:
        """Apply (op, attr, values) changes; op in add/delete/delete-values/replace."""
        if not changes:
            return
        ops = {
            "add": ildap.MODIFY_ADD,
            "delete": ildap.MODIFY_DELETE,
            "delete-values": ildap.MODIFY_DELETE,
            "replace": ildap.MODIFY_REPLACE,
        }
        mods: dict[str, list] = {}
        for op, attr, values in changes:
            mods.setdefault(attr, []).append((ops[op], list(values)))
        self.conn.modify(dn, mods)

    def delete(self, dn: str) -> None:
        self.conn.delete(dn)

    def rename(self, dn: str, new_rdn: str, new_parent: Optional[str] = None) -> None:
        self.conn.modify_dn(dn, new_rdn, deleteoldrdn=True, newSuperior=new_parent)

    def close(self) -> None:
        try:
            self.conn.close()
        except Exception:
            pass
