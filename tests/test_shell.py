"""Exercise shell commands against an in-memory directory (no server needed)."""

import fnmatch
import re
import sys

import pytest

from shelldap_ng.connection import SCOPE_BASE, SCOPE_ONE, Entry
from shelldap_ng.dn import dn_equal, join_dn, normalize_dn, parent_dn, rdn_of, split_dn
from shelldap_ng.shell import Shell

BASE = "DC=corp,DC=local"


class FakeError(Exception):
    pass


class FakeDirectory:
    """Just enough of Directory for the shell: equality filters and presence."""

    def __init__(self):
        self.base = BASE
        self.domain = "corp.local"
        self.username = "alice"
        self.server = "dc01"
        self.is_ad = True
        self.page_size = 500
        self.root_dse = Entry("", {})
        self.entries = {}
        self.calls = []
        self._add(BASE, objectClass=[b"top", b"domainDNS"], dc=[b"corp"])
        self._add("CN=Users," + BASE, objectClass=[b"top", b"container"])
        self._add("CN=alice,CN=Users," + BASE, objectClass=[b"top", b"user"], sAMAccountName=[b"alice"],
                  description=[b"first"])
        self._add("CN=Domain Admins,CN=Users," + BASE, objectClass=[b"top", b"group"],
                  member=[b"CN=alice,CN=Users," + BASE.encode()])
        self._add("OU=Sales," + BASE, objectClass=[b"top", b"organizationalUnit"])

    def _add(self, dn, **attrs):
        self.entries[normalize_dn(dn)] = Entry(dn, dict(attrs))

    def _match(self, e, flt):
        if flt.startswith("(|"):
            return any(self._match(e, f"({t})") for t in re.findall(r"\(([^()|]+)\)", flt[2:-1]))
        m = re.fullmatch(r"\((\w+)=(.*)\)", flt)
        if not m:
            return True
        attr, val = m.groups()
        if val == "*":
            return bool(e.get(attr)) or attr.lower() == "objectclass"
        values = list(e.get(attr))
        if attr.lower() in ("cn", "ou", "name"):  # the RDN value is always an attribute in AD
            rdn = rdn_of(e.dn)
            if rdn.split("=")[0].lower() == attr.lower():
                values.append(rdn.split("=", 1)[1].encode())
        pattern = re.sub(r"\\([0-9a-f]{2})", lambda m: chr(int(m.group(1), 16)), val).lower()
        return any(fnmatch.fnmatchcase(v.decode().lower(), pattern) for v in values)

    def search(self, base, flt="(objectClass=*)", scope="wholeSubtree", attrs=None, **_):
        nb = split_dn(base)
        out = []
        for e in self.entries.values():
            d = split_dn(e.dn)
            if [normalize_dn(x) for x in d[len(d) - len(nb):]] != [normalize_dn(x) for x in nb]:
                continue
            depth = len(d) - len(nb)
            if (scope == SCOPE_BASE and depth != 0) or (scope == SCOPE_ONE and depth != 1):
                continue
            if self._match(e, flt):
                out.append(e)
        if scope == SCOPE_BASE and not out:
            raise FakeError(32)
        return out

    def read(self, dn, attrs=None):
        return self.entries.get(normalize_dn(dn))

    def exists(self, dn):
        return normalize_dn(dn) in self.entries

    def children(self, dn, attrs=None, flt="(objectClass=*)"):
        return self.search(dn, flt, scope=SCOPE_ONE)

    def add(self, dn, attrs):
        self.calls.append(("add", dn, attrs))
        self.entries[normalize_dn(dn)] = Entry(dn, dict(attrs))

    def modify(self, dn, changes):
        self.calls.append(("modify", dn, changes))
        e = self.entries[normalize_dn(dn)]
        for op, attr, vals in changes:
            if op == "replace":
                e.attrs[attr] = vals
            elif op == "delete":
                e.attrs.pop(attr, None)
            elif op == "add":
                e.attrs.setdefault(attr, []).extend(vals)
            elif op == "delete-values":
                e.attrs[attr] = [v for v in e.attrs[attr] if v not in vals]

    def delete(self, dn):
        self.calls.append(("delete", dn))
        assert not self.children(dn), "deleting non-leaf"
        del self.entries[normalize_dn(dn)]

    def rename(self, dn, new_rdn, new_parent=None):
        self.calls.append(("rename", dn, new_rdn, new_parent))
        e = self.entries.pop(normalize_dn(dn))
        e.dn = join_dn([new_rdn] + split_dn(new_parent or parent_dn(dn)))
        self.entries[normalize_dn(e.dn)] = e


@pytest.fixture
def sh():
    shell = Shell(FakeDirectory(), interactive=False)
    return shell


def run(sh, capsys, line):
    sh.onecmd(line)
    return capsys.readouterr()


def test_navigation(sh, capsys):
    run(sh, capsys, "cd CN=Users")
    assert dn_equal(sh.cwd, "CN=Users," + BASE)
    run(sh, capsys, "cd ..")
    assert dn_equal(sh.cwd, BASE)
    run(sh, capsys, "cd -")
    assert dn_equal(sh.cwd, "CN=Users," + BASE)
    run(sh, capsys, "cd ../Sales")  # bare names match child RDN values
    assert dn_equal(sh.cwd, "OU=Sales," + BASE)
    run(sh, capsys, "cd")
    assert dn_equal(sh.cwd, BASE)
    run(sh, capsys, "cd CN=alice,CN=Users," + BASE)
    assert rdn_of(sh.cwd) == "CN=alice"
    err = run(sh, capsys, "cd CN=nope").err
    assert "no such entry" in err and rdn_of(sh.cwd) == "CN=alice"
    out = run(sh, capsys, "pwd").out
    assert out.strip() == "CN=alice,CN=Users," + BASE


def test_ls_and_cat(sh, capsys):
    out = run(sh, capsys, "ls").out.split()
    assert out == ["CN=Users/", "OU=Sales/"]
    out = run(sh, capsys, "ls -R").out.split("\n")
    assert "CN=Domain Admins,CN=Users" in out and "CN=alice,CN=Users" in out
    out = run(sh, capsys, "ls Users").out.split("\n")
    assert out[:2] == ["CN=alice", "CN=Domain Admins"]
    out = run(sh, capsys, "cat Users/alice").out
    assert "dn: CN=alice,CN=Users," + BASE in out and "sAMAccountName: alice" in out
    run(sh, capsys, "cd Users")
    out = run(sh, capsys, "cat CN=Dom*").out
    assert "member: CN=alice" in out
    out = run(sh, capsys, r"cat Domain\ Admins").out
    assert "member: CN=alice" in out


def test_mkdir_mv_rm(sh, capsys):
    run(sh, capsys, "mkdir Eng")
    assert sh.d.exists("OU=Eng," + BASE)
    run(sh, capsys, "mv Users/alice Eng")
    assert sh.d.exists("CN=alice,OU=Eng," + BASE)
    run(sh, capsys, "mv Eng/alice Eng/bob")
    assert sh.d.calls[-1] == ("rename", "CN=alice,OU=Eng," + BASE, "CN=bob", None)
    run(sh, capsys, "rm -r Eng")
    assert not sh.d.exists("OU=Eng," + BASE) and not sh.d.exists("CN=bob,OU=Eng," + BASE)


def test_edit(sh, capsys, tmp_path, monkeypatch):
    script = tmp_path / "ed.py"
    script.write_text(
        "import sys\np=sys.argv[1]\nt=open(p).read()\n"
        "t=t.replace('description: first','description: second\\ninfo: added')\n"
        "open(p,'w').write(t)\n"
    )
    sh.env["editor"] = f"{sys.executable} {script}"
    out = run(sh, capsys, "edit Users/alice").out
    assert "modified" in out
    e = sh.d.read("CN=alice,CN=Users," + BASE)
    assert e.get("description") == [b"second"] and e.get("info") == [b"added"]
    op, dn, changes = sh.d.calls[-1]
    assert sorted(c[0] for c in changes) == ["add", "replace"]


def test_cp(sh, capsys):
    run(sh, capsys, "cp Users/alice Users/carol")
    e = sh.d.read("CN=carol,CN=Users," + BASE)
    assert e is not None and e.get("cn") == [b"carol"] and e.get("description") == [b"first"]


def test_help_lists_commands(sh, capsys):
    out = run(sh, capsys, "help").out
    for c in ("cat", "cd", "ls", "edit", "rm", "mv", "cp", "passwd", "inspect", "setenv"):
        assert re.search(rf"^\s+{c}\b", out, re.M), c


def test_completion(sh):
    assert sh.completedefault("CN=U", "ls CN=U", 3, 7) == ["CN=Users"]
    sh.cwd = "CN=Users," + BASE
    # cursor after an escaped space: readline's text is only 'Ad'
    assert sh.completedefault("Ad", r"cd Domain\ Ad", 11, 13) == ["Admins"]


def test_find(sh, capsys):
    out = run(sh, capsys, "find admin").out.splitlines()
    assert out == ["CN=Domain Admins,CN=Users," + BASE]
    out = run(sh, capsys, "find Domain Admins").out.splitlines()  # no quotes needed
    assert out == ["CN=Domain Admins,CN=Users," + BASE]
    out = run(sh, capsys, "find ALI").out.splitlines()  # case-insensitive, sAMAccountName or cn
    assert out == ["CN=alice,CN=Users," + BASE]
    out = run(sh, capsys, "find (objectClass=group)").out.splitlines()
    assert out == ["CN=Domain Admins,CN=Users," + BASE]
    run(sh, capsys, "cd Sales")
    assert run(sh, capsys, "find alice").out == ""  # only searches beneath cwd
    assert "usage: find" in run(sh, capsys, "find").err


def test_term_filter_escaping(sh):
    assert sh._term_filter("a(b)") == "(|" + "".join(
        f"({n}=*a\\28b\\29*)" for n in ["cn", "ou", "name", "displayName", "sAMAccountName", "userPrincipalName", "mail"]
    ) + ")"
    assert sh._term_filter("svc_*").startswith("(|(cn=svc_*)")
    assert sh._term_filter("cn=x") == "(cn=x)"


POL_A = "CN={31B2F340-016D-11D2-945F-00C04FB984F9},CN=Policies,CN=System," + BASE
POL_B = "CN={6AC1786C-016F-11D2-945F-00C04FB984F9},CN=Policies,CN=System," + BASE


@pytest.fixture
def gpo_sh(sh):
    d = sh.d
    d._add("CN=System," + BASE, objectClass=[b"container"])
    d._add("CN=Policies,CN=System," + BASE, objectClass=[b"container"])
    d._add(POL_A, objectClass=[b"groupPolicyContainer"], displayName=[b"Default Domain Policy"])
    d._add("CN=Machine," + POL_A, objectClass=[b"container"])
    d._add(POL_B, objectClass=[b"groupPolicyContainer"], displayName=[b"Other Policy"])
    d._add("CN=Machine," + POL_B, objectClass=[b"container"])
    link = lambda dn, opt: f"[LDAP://{dn.lower()};{opt}]".encode()  # noqa: E731
    # Domain root: A enforced then B, so B is link order 1 and A is link order 2.
    d.entries[normalize_dn(BASE)].attrs["gPLink"] = [link(POL_A, 2) + link(POL_B, 0)]
    d.entries[normalize_dn("OU=Sales," + BASE)].attrs["gPLink"] = [link(POL_A, 1)]
    d._add("OU=Other," + BASE, objectClass=[b"organizationalUnit"], gPLink=[link(POL_B, 0)])
    return sh


def test_findlink_by_path(gpo_sh, capsys):
    out = run(gpo_sh, capsys, "findlink " + POL_A).out.splitlines()
    assert out == [
        BASE + "  (enabled, enforced, link order 2)",
        "OU=Sales," + BASE + "  (disabled, link order 1)",
    ]


def test_findlink_from_inside_policy(gpo_sh, capsys):
    run(gpo_sh, capsys, "cd " + "CN=Machine," + POL_B)
    out = run(gpo_sh, capsys, "findlink").out.splitlines()
    assert out == [BASE + "  (enabled, link order 1)", "OU=Other," + BASE + "  (enabled, link order 1)"]


def test_findlink_by_guid_and_errors(gpo_sh, capsys):
    out = run(gpo_sh, capsys, "findlink 31b2f340-016d-11d2-945f-00c04fb984f9").out.splitlines()
    assert len(out) == 2 and out[1].startswith("OU=Sales,")
    assert "not a group policy" in run(gpo_sh, capsys, "findlink").err  # cwd is the domain root
    assert "no such policy" in run(gpo_sh, capsys, "findlink {00000000-0000-0000-0000-000000000000}").err
