import base64

import pytest

from shelldap_ng import dn, ldif
from shelldap_ng.decode import render_value, sid_to_str, str_to_sid
from shelldap_ng.shell import split_flags, tokenize


def test_split_dn_escapes():
    assert dn.split_dn(r"CN=Smith\, John,OU=Users,DC=corp,DC=local") == [
        r"CN=Smith\, John", "OU=Users", "DC=corp", "DC=local",
    ]
    assert dn.split_dn('CN="a,b",DC=x') == ['CN="a,b"', "DC=x"]
    assert dn.split_dn("") == []


def test_dn_helpers():
    base = "DC=corp,DC=local"
    assert dn.domain_to_base("corp.local") == base
    assert dn.parent_dn("CN=a,OU=b," + base) == "OU=b," + base
    assert dn.rdn_value(r"CN=Smith\, John") == "Smith, John"
    assert dn.rdn_value(r"CN=caf\c3\a9") == "café"
    assert dn.dn_equal("cn=A, ou=B,dc=corp,dc=local", "CN=a,OU=b," + base)
    assert dn.is_descendant("CN=a,OU=b," + base, base)
    assert not dn.is_descendant(base, "OU=b," + base)
    assert dn.relative_dn("CN=a,OU=b," + base, base) == "CN=a,OU=b"
    assert dn.relative_dn(base, base) == "."
    assert dn.escape_value("Smith, John") == r"Smith\, John"
    assert dn.looks_like_rdn("CN=foo") and not dn.looks_like_rdn("foo") and not dn.looks_like_rdn("../x")


def test_ldif_roundtrip():
    attrs = {
        "objectClass": [b"top", b"user"],
        "description": [b"hello: world"],
        "objectGUID": [bytes(range(16))],
        "comment": [b" leading space"],
        "info": ["unicode ✓".encode()],
    }
    text = ldif.format_entry("CN=x,DC=y", attrs)
    assert "objectGUID:: " in text and "comment:: " in text and "info: unicode ✓" in text
    [(d, parsed)] = ldif.parse_entries(text)
    assert d == "CN=x,DC=y" and parsed == attrs


def test_ldif_folding_and_comments():
    text = "# comment\ndn: CN=x,DC=y\ndescription: abc\n def\nmember: a\nMember: b\n"
    [(_, attrs)] = ldif.parse_entries(text)
    assert attrs == {"description": [b"abcdef"], "member": [b"a", b"b"]}
    long = ldif.format_line("description", b"x" * 200, wrap=76)
    [(_, attrs)] = ldif.parse_entries("dn: a=b\n" + long + "\n")
    assert attrs["description"] == [b"x" * 200]


def test_ldif_errors():
    with pytest.raises(ldif.LDIFError):
        ldif.parse_entries("description: no dn\n")
    with pytest.raises(ldif.LDIFError):
        ldif.parse_entries("dn: a=b\ngarbage line\n")


def test_diff_attrs():
    old = {"description": [b"a"], "member": [b"1", b"2", b"3"], "info": [b"x"]}
    new = {"description": [b"b"], "member": [b"1", b"3", b"4"], "mail": [b"m"]}
    changes = ldif.diff_attrs(old, new)
    assert ("delete", "info", []) in changes
    assert ("replace", "description", [b"b"]) in changes
    assert ("delete-values", "member", [b"2"]) in changes
    assert ("add", "member", [b"4"]) in changes
    assert ("add", "mail", [b"m"]) in changes
    assert ldif.diff_attrs(old, dict(old)) == []


def test_decode():
    sid = "S-1-5-21-1004336348-1177238915-682003330-512"
    assert sid_to_str(str_to_sid(sid)) == sid
    assert render_value("objectSid", str_to_sid(sid)) == sid
    assert render_value("userAccountControl", b"66050") == "66050  # ACCOUNTDISABLE|NORMAL_ACCOUNT|DONT_EXPIRE_PASSWORD"
    assert render_value("pwdLastSet", b"0").endswith("never")
    assert render_value("accountExpires", b"9223372036854775807").endswith("never expires")
    assert render_value("objectGUID", bytes(16)) == "{00000000-0000-0000-0000-000000000000}"
    assert render_value("description", b"x") is None


def test_tokenize_and_flags():
    assert tokenize(r"cat CN=Smith\,\ John") == ["cat", r"CN=Smith\, John"]
    assert tokenize(r"cat 'CN=Smith\, John'") == ["cat", r"CN=Smith\, John"]
    assert tokenize(r'cd "CN=Domain Admins"') == ["cd", "CN=Domain Admins"]
    assert tokenize(r"cd CN=Domain\ Admins") == ["cd", "CN=Domain Admins"]
    assert tokenize("grep (|(cn=a)(cn=b)) mail") == ["grep", "(|(cn=a)(cn=b))", "mail"]
    assert split_flags(["-lR", "x"], "lR") == ({"l", "R"}, ["x"])
    with pytest.raises(ValueError):
        split_flags(["-z"], "l")
