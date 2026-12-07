"""The interactive shell: navigate an LDAP directory like a filesystem."""

from __future__ import annotations

import cmd
import fnmatch
import getpass
import os
import re
import shlex
import subprocess
import sys
import tempfile
import traceback
from typing import Callable, Optional

from shelldap_ng import ldif
from shelldap_ng.connection import SCOPE_ONE, SCOPE_SUB, Directory, Entry, LDAPError
from shelldap_ng.decode import render_value
from shelldap_ng.dn import (
    dn_equal,
    escape_value,
    is_descendant,
    join_dn,
    looks_like_rdn,
    normalize_dn,
    parent_dn,
    rdn_attr,
    rdn_of,
    rdn_value,
    relative_dn,
    split_dn,
)

try:
    import readline
except ImportError:  # pragma: no cover - Windows without pyreadline
    readline = None

HISTORY_FILE = os.path.expanduser("~/.shelldap_ng_history")

CONTAINER_CLASSES = {
    "container",
    "organizationalunit",
    "builtindomain",
    "domaindns",
    "domain",
    "lostandfound",
    "msds-quotacontainer",
    "configuration",
    "dmd",
    "crossrefcontainer",
    "sitescontainer",
    "site",
    "serverscontainer",
    "server",
    "ntdsservice",
    "subnetcontainer",
    "intersitetransportcontainer",
    "physicallocation",
    "rpccontainer",
    "msimaging-psps",
    "msds-passwordsettingscontainer",
    "dcobject",
    "organization",
    "country",
    "locality",
}

# Attributes that are system-generated in AD and must not be copied by `cp`.
COPY_SKIP = {
    "distinguishedname", "name", "objectguid", "objectsid", "whencreated", "whenchanged",
    "usncreated", "usnchanged", "dscorepropagationdata", "instancetype", "memberof",
    "lastlogon", "lastlogoff", "lastlogontimestamp", "logoncount", "badpwdcount",
    "badpasswordtime", "pwdlastset", "primarygroupid", "samaccounttype", "objectcategory",
    "iscriticalsystemobject", "systemflags", "showinadvancedviewonly", "creatorsname",
    "modifiersname", "createtimestamp", "modifytimestamp", "entryuuid", "entrycsn",
    "subschemasubentry", "hassubordinates", "structuralobjectclass", "entrydn",
}

EDIT_HEADER = """\
# Edit this entry, then save and quit the editor.
#   - lines are 'attribute: value' (or 'attribute:: base64' for binary values)
#   - repeat a line for each value of a multi-valued attribute
#   - delete every line of an attribute to remove it
#   - changing the dn: line is not supported here; use 'mv' to rename
"""


def tokenize(line: str) -> list[str]:
    """Split a command line on whitespace.

    Quotes ("..." or '...') group words; a backslash before a space escapes
    it. Other backslashes are kept as-is so DN escapes like 'CN=Smith\\, J'
    reach the server untouched.
    """
    tokens: list[str] = []
    cur: list[str] = []
    quote: Optional[str] = None
    have = False
    i = 0
    while i < len(line):
        ch = line[i]
        if quote:
            if ch == quote:
                quote = None
            else:
                cur.append(ch)
        elif ch in "\"'":
            quote = ch
            have = True
        elif ch == "\\" and i + 1 < len(line) and line[i + 1] == " ":
            cur.append(" ")
            have = True
            i += 1
        elif ch.isspace():
            if cur or have:
                tokens.append("".join(cur))
            cur, have = [], False
        else:
            cur.append(ch)
            have = True
        i += 1
    if quote:
        raise ValueError("unterminated quote")
    if cur or have:
        tokens.append("".join(cur))
    return tokens


GUID_RE = re.compile(r"\{[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}", re.I)
# One gPLink entry: [LDAP://cn={GUID},cn=policies,cn=system,DC=...;options]
GPLINK_RE = re.compile(r"\[LDAP://([^;\]]+);(\d+)\]", re.I)


def escape_filter_value(text: str) -> str:
    """Escape LDAP filter specials (RFC 4515), keeping '*' as a wildcard."""
    return "".join("\\%02x" % ord(c) if c in "()\\\0" else c for c in text)


def split_flags(args: list[str], allowed: str) -> tuple[set[str], list[str]]:
    """Pull single-letter flags (e.g. -lR) off the front of args."""
    flags: set[str] = set()
    rest = list(args)
    while rest and rest[0].startswith("-") and len(rest[0]) > 1 and rest[0] != "--":
        for c in rest[0][1:]:
            if c not in allowed:
                raise ValueError(f"unknown option -{c}")
            flags.add(c)
        rest.pop(0)
    if rest and rest[0] == "--":
        rest.pop(0)
    return flags, rest


class UsageError(Exception):
    pass


def command(usage: str):
    """Attach a usage string and wrap argument parsing / error handling."""

    def wrap(fn: Callable[["Shell", list[str]], None]):
        def do(self: "Shell", line: str):
            try:
                args = tokenize(line)
                fn(self, args)
            except UsageError as exc:
                if str(exc):
                    print(f"error: {exc}", file=sys.stderr)
                print(f"usage: {usage}", file=sys.stderr)
            except ValueError as exc:
                print(f"error: {exc}", file=sys.stderr)

        do.__doc__ = f"{usage}\n\n{fn.__doc__ or ''}".rstrip()
        do.usage = usage
        return do

    return wrap


class Shell(cmd.Cmd):
    intro = None

    def __init__(self, directory: Directory, interactive: bool = True):
        super().__init__()
        self.d = directory
        self.cwd = directory.base
        self.prev = directory.base
        self.interactive = interactive
        self._child_cache: dict[str, list[Entry]] = {}
        self.env: dict[str, str] = {
            "confirm": "1",
            "decode": "1",
            "sort": "1",
            "debug": "0",
            "editor": os.environ.get("VISUAL") or os.environ.get("EDITOR") or "vi",
            "pagesize": str(directory.page_size),
        }
        if not interactive:
            self.use_rawinput = False
            self.env["confirm"] = "0"
        self._update_prompt()

    # -- plumbing ---------------------------------------------------------

    def flag(self, name: str) -> bool:
        return self.env.get(name, "0").lower() not in ("0", "", "no", "false", "off")

    def _update_prompt(self):
        if not self.interactive:
            self.prompt = ""
            return
        if dn_equal(self.cwd, self.d.base):
            where = "~"
        else:
            where = rdn_of(self.cwd) or "(root)"
        self.prompt = f"{where} > "

    def emptyline(self):
        pass

    def default(self, line):
        name = line.split()[0] if line.split() else line
        print(f"{name}: command not found (try 'help')", file=sys.stderr)

    def onecmd(self, line):
        try:
            return super().onecmd(line)
        except KeyboardInterrupt:
            print("^C")
        except LDAPError as exc:
            print(f"ldap error: {exc.getErrorString() or exc}", file=sys.stderr)
            if self.flag("debug"):
                traceback.print_exc()
        except (OSError, ConnectionError) as exc:
            print(f"connection error: {exc}", file=sys.stderr)
            if self.flag("debug"):
                traceback.print_exc()
        except Exception as exc:  # keep the shell alive
            print(f"error: {exc}", file=sys.stderr)
            if self.flag("debug"):
                traceback.print_exc()
        return False

    def postcmd(self, stop, line):
        self._update_prompt()
        return stop

    def cmdloop(self, intro=None):
        if readline is not None and self.interactive:
            readline.set_completer_delims(" \t\n")
            try:
                readline.read_history_file(HISTORY_FILE)
            except (FileNotFoundError, OSError):
                pass
        while True:
            try:
                super().cmdloop(intro)
                break
            except KeyboardInterrupt:
                print("^C")
                intro = None
        if readline is not None and self.interactive:
            try:
                readline.set_history_length(2000)
                readline.write_history_file(HISTORY_FILE)
            except OSError:
                pass

    def invalidate(self):
        self._child_cache.clear()

    def children(self, dn: str) -> list[Entry]:
        key = normalize_dn(dn)
        if key not in self._child_cache:
            self._child_cache[key] = self.d.children(dn, attrs=["objectClass"])
        return self._child_cache[key]

    def confirm(self, question: str) -> bool:
        if not self.flag("confirm"):
            return True
        try:
            return input(f"{question} [y/N] ").strip().lower() in ("y", "yes")
        except EOFError:
            return False

    def rel(self, dn: str) -> str:
        return relative_dn(dn, self.cwd)

    # -- path resolution --------------------------------------------------

    def _is_absolute(self, path: str) -> bool:
        rdns = split_dn(path)
        if not rdns:
            return False
        if rdn_attr(rdns[-1]).lower() == "dc":
            return True
        base = split_dn(self.d.base)
        return len(rdns) >= len(base) and bool(base) and is_descendant(path, self.d.base)

    def _lookup_child(self, parent: str, name: str) -> Optional[str]:
        for child in self.children(parent):
            if rdn_value(rdn_of(child.dn)).lower() == name.lower():
                return child.dn
        return None

    def resolve(self, path: str, must_exist: bool = False, bare_attr: str = "CN") -> str:
        """Turn a user-supplied path into a DN.

        Accepts '.', '..', '~', '-', relative RDN chains (CN=foo,OU=bar),
        absolute DNs, '/'-separated paths like ../OU=Sales, and bare names
        matched against children of the current directory.
        """
        path = path.strip()
        if path in ("", "."):
            return self.cwd
        if path in ("~", "/"):
            return self.d.base
        if path == "-":
            return self.prev
        if self._is_absolute(path):
            dn = path
        else:
            # '/' separates levels, parent first (escape a literal slash as \/)
            parts = [p.replace("\\/", "/") for p in re.split(r"(?<!\\)/", path)]
            cur = self.cwd
            for i, part in enumerate(parts):
                if part in ("", "."):
                    continue
                if part == "~" and i == 0:
                    cur = self.d.base
                elif part == "..":
                    cur = parent_dn(cur)
                elif looks_like_rdn(part):
                    cur = join_dn(split_dn(part) + split_dn(cur))
                else:
                    found = self._lookup_child(cur, part)
                    if found is None:
                        if must_exist:
                            raise ValueError(f"{part}: no such entry")
                        found = join_dn([f"{bare_attr}={escape_value(part)}"] + split_dn(cur))
                    cur = found
            dn = cur
        if must_exist and not self.d.exists(dn):
            raise ValueError(f"{path}: no such entry")
        return dn

    def expand(self, target: str, base: Optional[str] = None) -> list[Entry]:
        """Expand a target that may be a filter '(...)', a glob, or a path."""
        base = base or self.cwd
        if target.startswith("("):
            return self.d.search(base, target, scope=SCOPE_ONE, attrs=["objectClass"])
        if any(c in target for c in "*?"):
            pattern = target.lower()
            matches = []
            for child in self.children(base):
                rdn = rdn_of(child.dn)
                if fnmatch.fnmatchcase(rdn.lower(), pattern) or fnmatch.fnmatchcase(rdn_value(rdn).lower(), pattern):
                    matches.append(child)
            if not matches:
                raise ValueError(f"{target}: no match")
            return matches
        dn = self.resolve(target, must_exist=True)
        return [Entry(dn)]

    # -- completion -------------------------------------------------------

    def completedefault(self, text, line, begidx, endidx):
        try:
            words = tokenize(line[:endidx] + "\0")
        except ValueError:
            return []
        word = words[-1][:-1] if words else ""
        # Directory part for '/'-separated paths
        if "/" in word:
            head, _, tail = word.rpartition("/")
            try:
                parent = self.resolve(head or "/")
            except Exception:
                return []
            prefix = head + "/"
        else:
            parent, prefix, tail = self.cwd, "", word
        try:
            kids = self.children(parent)
        except Exception:
            return []
        cands = []
        for child in kids:
            rdn = rdn_of(child.dn)
            for form in (rdn, rdn_value(rdn)):
                if form.lower().startswith(tail.lower()):
                    cands.append(prefix + form)
                    break
        # readline only replaces `text` (the part after the last raw space), so
        # trim each candidate by whatever of the word precedes it.
        skip = len(word.replace(" ", "\\ ")) - len(text)
        return [c.replace(" ", "\\ ")[skip:] for c in sorted(set(cands), key=str.lower)]

    def complete_setenv(self, text, *_):
        return [k + "=" for k in self.env if k.startswith(text)]

    complete_export = complete_setenv

    def complete_help(self, text, *_):
        return [n[3:] for n in self.get_names() if n.startswith("do_" + text)]

    # -- output helpers ---------------------------------------------------

    def print_entry(self, entry: Entry, raw: bool = False):
        render = None if raw or not self.flag("decode") else render_value
        attrs = entry.attrs
        if self.flag("sort"):
            attrs = dict(sorted(attrs.items(), key=lambda kv: (kv[0].lower() != "objectclass", kv[0].lower())))
        sys.stdout.write(ldif.format_entry(entry.dn, attrs, render=render))
        print()

    def is_container(self, entry: Entry) -> bool:
        return any(v.decode(errors="ignore").lower() in CONTAINER_CLASSES for v in entry.get("objectClass"))

    def edit_text(self, text: str) -> Optional[str]:
        fd, path = tempfile.mkstemp(prefix="shelldap_ng-", suffix=".ldif")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(text)
            before = os.stat(path).st_mtime_ns
            try:
                subprocess.call(shlex.split(self.env["editor"]) + [path])
            except FileNotFoundError:
                raise ValueError(f"editor not found: {self.env['editor']} (setenv editor ...)") from None
            if os.stat(path).st_mtime_ns == before:
                with open(path, encoding="utf-8") as fh:
                    if fh.read() == text:
                        return None
            with open(path, encoding="utf-8") as fh:
                return fh.read()
        finally:
            try:
                os.unlink(path)
            except OSError:
                pass

    # -- navigation -------------------------------------------------------

    @command("cd [dn|rdn|name|..|~|-]")
    def do_cd(self, args):
        """Change the current working entry. With no argument, return to the base DN."""
        if len(args) > 1:
            raise UsageError()
        target = self.resolve(args[0] if args else "~", must_exist=True)
        self.prev, self.cwd = self.cwd, target

    do_chdir = do_cd

    @command("pwd")
    def do_pwd(self, args):
        """Print the full DN of the current working entry."""
        print(self.cwd)

    @command("ls [-l] [-R] [-a] [path|filter|glob] [attribute ...]")
    def do_ls(self, args):
        """List entries beneath the current (or given) entry.

          -l   long listing: structural objectClass and description
          -R   recursive (whole subtree)
          -a   include every attribute named after the target in the output
        A filter like (objectClass=user) or a glob like CN=adm* narrows the listing.
        Extra arguments after the target are attributes to show next to each entry."""
        flags, rest = split_flags(args, "lRa")
        target = rest[0] if rest else None
        extra = rest[1:]
        base, flt = self.cwd, "(objectClass=*)"
        glob = None
        if target:
            if target.startswith("("):
                flt = target
            elif any(c in target for c in "*?"):
                glob = target.lower()
            else:
                base = self.resolve(target, must_exist=True)
        attrs = ["objectClass"]
        if "l" in flags:
            attrs += ["description", "whenChanged"]
        attrs += extra
        scope = SCOPE_SUB if "R" in flags else SCOPE_ONE
        entries = self.d.search(base, flt, scope=scope, attrs=attrs)
        if scope == SCOPE_SUB:
            entries = [e for e in entries if not dn_equal(e.dn, base)]
        if glob:
            entries = [
                e for e in entries
                if fnmatch.fnmatchcase(rdn_of(e.dn).lower(), glob) or fnmatch.fnmatchcase(rdn_value(rdn_of(e.dn)).lower(), glob)
            ]
        if self.flag("sort"):
            entries.sort(key=lambda e: [r.lower() for r in reversed(split_dn(relative_dn(e.dn, base)))])
        for e in entries:
            name = relative_dn(e.dn, base)
            if self.is_container(e):
                name += "/"
            cols = []
            if "l" in flags:
                classes = [v.decode(errors="replace") for v in e.get("objectClass")]
                cols.append(f"{(classes[-1] if classes else '?'):<24}")
                cols.append(f"{e.first('whenChanged')[:14]:<14}")
            cols.append(name)
            if "l" in flags and e.get("description"):
                cols.append(f"  # {e.first('description')}")
            for a in extra:
                for v in e.get(a):
                    shown = render_value(a, v) if self.flag("decode") else None
                    cols.append(f"{a}={shown if shown is not None else v.decode(errors='replace')}")
            print("  ".join(cols))

    do_list = do_ls
    do_dir = do_ls

    # -- reading ----------------------------------------------------------

    @command("cat [-r] <target|.|*|filter> [attribute ...]")
    def do_cat(self, args):
        """Show entries as LDIF.

          -r   raw output (don't decode SIDs, GUIDs, timestamps and flags)
        Defaults to all user attributes; name attributes to restrict output,
        or use '+' for operational attributes (e.g. cat . '*' +)."""
        flags, rest = split_flags(args, "r")
        if not rest:
            raise UsageError()
        attrs = rest[1:] or ["*"]
        for target in self.expand(rest[0]):
            e = self.d.read(target.dn, attrs)
            if e is None:
                print(f"{self.rel(target.dn)}: no such entry", file=sys.stderr)
                continue
            self.print_entry(e, raw="r" in flags)

    do_show = do_cat

    @command("grep [-r] [-l] <filter|text> [attribute ...]")
    def do_grep(self, args):
        """Search beneath the current entry (one level; -r for the whole subtree).

        A bare word is turned into a substring search over the usual naming
        attributes. With attributes named, matching entries are shown as LDIF;
        -l prints full DNs instead of DNs relative to the current entry."""
        flags, rest = split_flags(args, "rl")
        self._search(rest, SCOPE_SUB if "r" in flags else SCOPE_ONE, full="l" in flags)

    @command("search [-l] <filter|text> [attribute ...]")
    def do_search(self, args):
        """Search the whole subtree beneath the current entry (same as grep -r)."""
        flags, rest = split_flags(args, "l")
        self._search(rest, SCOPE_SUB, full="l" in flags)

    @command("find <text|filter>")
    def do_find(self, args):
        """Search the whole subtree beneath the current entry and print the full
        DN of every match.

        Text is matched as a substring of the usual naming attributes (cn, name,
        sAMAccountName, displayName, mail, ...), case-insensitively; use * for
        your own wildcards (find svc_*). Words don't need quoting: find Domain Admins.
        An LDAP filter like (servicePrincipalName=*) is used as-is."""
        if not args:
            raise UsageError()
        term = args[0] if args[0].startswith("(") and len(args) == 1 else " ".join(args)
        entries = self.d.search(self.cwd, self._term_filter(term), scope=SCOPE_SUB, attrs=["1.1"])
        dns = sorted((e.dn for e in entries), key=lambda d: [r.lower() for r in reversed(split_dn(d))])
        for dn in dns:
            print(dn)
        if self.interactive:
            print(f"# {len(dns)} match(es)", file=sys.stderr)

    @command("findlink [policy]")
    def do_findlink(self, args):
        """List the containers (OUs, the domain, sites) whose gPLink applies a
        Group Policy Object.

        The policy may be given as a path or DN
        (CN={GUID},CN=Policies,CN=System,DC=acme,DC=local), or just its GUID.
        With no argument, uses the policy you are in (or beneath, e.g. its
        CN=Machine container). Each match shows the link status (enabled /
        disabled, enforced) and its link order on that container."""
        if len(args) > 1:
            raise UsageError()
        policy = self._policy_dn(args[0] if args else None)
        guid = GUID_RE.search(rdn_of(policy)).group(0)
        pol = self.d.read(policy, ["displayName"])
        if self.interactive:
            name = pol.first("displayName") if pol else ""
            print(f"# {name or '(no displayName)'}: {policy}", file=sys.stderr)

        bases = [self.d.base]
        config = self.d.root_dse.first("configurationNamingContext")
        if config:
            bases.append("CN=Sites," + config)  # site links live in the configuration NC
        found = []
        for base in bases:
            try:
                entries = self.d.search(base, f"(gPLink=*{guid}*)", scope=SCOPE_SUB, attrs=["gPLink"])
            except LDAPError:
                if base == self.d.base:
                    raise
                continue
            for e in entries:
                links = GPLINK_RE.findall(e.first("gPLink"))
                for i, (link_dn, options) in enumerate(links):
                    if dn_equal(link_dn, policy):
                        found.append((e.dn, int(options), len(links) - i))
        found.sort(key=lambda f: [r.lower() for r in reversed(split_dn(f[0]))])
        for dn, options, order in found:
            status = "disabled" if options & 1 else "enabled"
            if options & 2:
                status += ", enforced"
            print(f"{dn}  ({status}, link order {order})")
        if self.interactive:
            print(f"# {len(found)} link(s)", file=sys.stderr)

    def _policy_dn(self, arg: Optional[str]) -> str:
        """Find the groupPolicyContainer DN named by arg, or containing the cwd."""
        if arg and GUID_RE.fullmatch("{" + arg.strip("{}") + "}"):
            dn = join_dn([f"CN={{{arg.strip('{}')}}}", "CN=Policies", "CN=System"] + split_dn(self.d.base))
            if not self.d.exists(dn):
                raise ValueError(f"{arg}: no such policy")
        else:
            dn = self.resolve(arg, must_exist=True) if arg else self.cwd
        rdns = split_dn(dn)
        for i in range(len(rdns) - 1):
            if GUID_RE.fullmatch(rdn_value(rdns[i])) and rdn_value(rdns[i + 1]).lower() == "policies":
                return join_dn(rdns[i:])
        where = arg or "the current entry"
        raise ValueError(f"{where} is not a group policy (expected CN={{GUID}},CN=Policies,...)")

    def _term_filter(self, term: str) -> str:
        """Turn a search term into an LDAP filter.

        '(...)' is used as-is and 'attr=value' gets wrapped in parentheses.
        Anything else becomes a substring match over the naming attributes.
        """
        if term.startswith("("):
            return term
        if looks_like_rdn(term):
            return f"({term})"
        value = escape_filter_value(term)
        t = value if "*" in term else f"*{value}*"
        if self.d.is_ad:
            names = ["cn", "ou", "name", "displayName", "sAMAccountName", "userPrincipalName", "mail"]
        else:
            names = ["cn", "ou", "uid", "mail"]
        return "(|" + "".join(f"({n}={t})" for n in names) + ")"

    def _search(self, rest: list[str], scope: str, full: bool = False):
        if not rest:
            raise UsageError()
        term, attrs = rest[0], rest[1:]
        entries = self.d.search(self.cwd, self._term_filter(term), scope=scope, attrs=attrs or ["1.1"])
        for e in entries:
            if attrs:
                self.print_entry(e)
            else:
                print(e.dn if full else self.rel(e.dn))
        if self.interactive:
            print(f"# {len(entries)} result(s)", file=sys.stderr)

    @command("whoami")
    def do_whoami(self, args):
        """Show the account you are bound as, its DN and group memberships."""
        user = self.d.username
        print(f"bound as: {self.d.domain}\\{user}" if user else "bound anonymously")
        if not user:
            return
        if self.d.is_ad:
            flt = f"(sAMAccountName={user.split('@')[0]})"
            res = self.d.search(self.d.base, flt, attrs=["memberOf", "objectSid"])
            for e in res:
                print(f"dn:       {e.dn}")
                if e.get("objectSid"):
                    print(f"sid:      {render_value('objectSid', e.get('objectSid')[0])}")
                for g in e.get("memberOf"):
                    print(f"memberOf: {g.decode(errors='replace')}")

    do_id = do_whoami

    @command("inspect <objectClass|attribute>")
    def do_inspect(self, args):
        """Show schema information for an object class or attribute."""
        if len(args) != 1:
            raise UsageError()
        name = args[0]
        schema = self.d.root_dse.first("schemaNamingContext")
        if schema:
            attrs = [
                "lDAPDisplayName", "cn", "description", "objectClass", "subClassOf", "objectClassCategory",
                "auxiliaryClass", "systemAuxiliaryClass", "possSuperiors", "systemPossSuperiors",
                "mustContain", "systemMustContain", "mayContain", "systemMayContain",
                "attributeID", "governsID", "attributeSyntax", "oMSyntax", "isSingleValued",
                "rangeLower", "rangeUpper", "searchFlags", "systemOnly", "isMemberOfPartialAttributeSet",
                "schemaIDGUID", "attributeSecurityGUID", "linkID",
            ]
            res = self.d.search(schema, f"(|(lDAPDisplayName={name})(cn={name}))", scope=SCOPE_ONE, attrs=attrs)
            if not res:
                raise ValueError(f"{name}: not found in schema")
            for e in res:
                self.print_entry(e)
            return
        sub = self.d.root_dse.first("subschemaSubentry") or "cn=Subschema"
        e = self.d.read(sub, ["objectClasses", "attributeTypes"])
        found = False
        needle = f"'{name.lower()}'"
        for attr in ("objectClasses", "attributeTypes"):
            for v in (e.get(attr) if e else []):
                s = v.decode(errors="replace")
                if needle in s.lower():
                    print(f"{attr}: {s}")
                    found = True
        if not found:
            raise ValueError(f"{name}: not found in schema")

    # -- writing ----------------------------------------------------------

    @command("edit <target>")
    def do_edit(self, args):
        """Edit an entry as LDIF in $EDITOR; changes are applied on save."""
        if len(args) != 1:
            raise UsageError()
        targets = self.expand(args[0])
        for t in targets:
            self._edit_one(t.dn)

    do_vi = do_edit

    def _edit_one(self, dn: str):
        entry = self.d.read(dn, ["*"])
        if entry is None:
            raise ValueError(f"{dn}: no such entry")
        text = EDIT_HEADER + "\n" + ldif.format_entry(entry.dn, entry.attrs)
        while True:
            edited = self.edit_text(text)
            if edited is None:
                print("no changes")
                return
            try:
                parsed = ldif.parse_entries(edited)
                if len(parsed) != 1:
                    raise ldif.LDIFError("expected exactly one entry")
                new_dn, new_attrs = parsed[0]
                if not dn_equal(new_dn, entry.dn):
                    raise ldif.LDIFError("the dn: line was changed; use 'mv' to rename")
                changes = ldif.diff_attrs(entry.attrs, new_attrs)
                if not changes:
                    print("no changes")
                    return
                self._show_changes(changes)
                if not self.confirm("apply these changes?"):
                    return
                self.d.modify(entry.dn, changes)
                self.invalidate()
                print("modified")
                return
            except (ldif.LDIFError, LDAPError) as exc:
                msg = exc.getErrorString() if isinstance(exc, LDAPError) else str(exc)
                print(f"error: {msg}", file=sys.stderr)
                if not self.interactive or input("re-edit? [Y/n] ").strip().lower() in ("n", "no"):
                    return
                text = edited

    def _show_changes(self, changes):
        for op, attr, values in changes:
            if op == "delete":
                print(f"  - {attr} (all values)")
            elif op == "delete-values":
                for v in values:
                    print(f"  - {ldif.format_line(attr, v)}")
            elif op == "add":
                for v in values:
                    print(f"  + {ldif.format_line(attr, v)}")
            else:
                for v in values:
                    print(f"  ~ {ldif.format_line(attr, v)}")

    @command("create <rdn> [objectClass ...]")
    def do_create(self, args):
        """Create a new entry beneath the current one, filling it in with $EDITOR.

        e.g. create CN=svc_backup user"""
        if not args:
            raise UsageError()
        rdn = args[0] if looks_like_rdn(args[0]) else f"CN={escape_value(args[0])}"
        classes = args[1:] or ([] if self.d.is_ad else ["top"])
        dn = join_dn(split_dn(rdn) + split_dn(self.cwd))
        lines = [EDIT_HEADER.splitlines()[0], f"dn: {dn}"]
        lines += [f"objectClass: {c}" for c in classes]
        if not args[1:]:
            lines.append("objectClass: ")  # placeholder for the user to fill in
        lines.append(f"{rdn_attr(rdn)}: {rdn_value(rdn)}")
        text = "\n".join(lines) + "\n"
        while True:
            edited = self.edit_text(text)
            if edited is None and not self.confirm("entry unchanged; create it anyway?"):
                return
            edited = edited if edited is not None else text
            try:
                parsed = ldif.parse_entries(edited)
                if len(parsed) != 1:
                    raise ldif.LDIFError("expected exactly one entry")
                new_dn, attrs = parsed[0]
                attrs = {k: [v for v in vs if v != b""] for k, vs in attrs.items()}
                attrs = {k: vs for k, vs in attrs.items() if vs}
                self.d.add(new_dn, attrs)
                self.invalidate()
                print(f"created {self.rel(new_dn)}")
                return
            except (ldif.LDIFError, LDAPError, ValueError) as exc:
                msg = exc.getErrorString() if isinstance(exc, LDAPError) else str(exc)
                print(f"error: {msg}", file=sys.stderr)
                if not self.interactive or input("re-edit? [Y/n] ").strip().lower() in ("n", "no"):
                    return
                text = edited

    do_touch = do_create

    @command("mkdir <name|OU=name|CN=name>")
    def do_mkdir(self, args):
        """Create a container: an organizationalUnit (OU=, the default) or, for CN=,
        a container (AD) / organizationalRole (other servers)."""
        if len(args) != 1:
            raise UsageError()
        rdn = args[0] if looks_like_rdn(args[0]) else f"OU={escape_value(args[0])}"
        attr = rdn_attr(rdn)
        # OpenLDAP & co. have no 'container' class; organizationalRole is the usual stand-in.
        cn_class = b"container" if self.d.is_ad else b"organizationalRole"
        oc = {"ou": b"organizationalUnit", "cn": cn_class}.get(attr.lower())
        if oc is None:
            raise ValueError("mkdir only makes OU= or CN= containers; use 'create' for others")
        dn = join_dn(split_dn(rdn) + split_dn(self.cwd))
        attrs = {"objectClass": [b"top", oc] if not self.d.is_ad else [oc], attr.lower(): [rdn_value(rdn).encode()]}
        self.d.add(dn, attrs)
        self.invalidate()

    @command("rm [-r] [-f] <target ...>")
    def do_rm(self, args):
        """Delete entries. -r deletes whole subtrees, -f skips confirmation."""
        flags, rest = split_flags(args, "rf")
        if not rest:
            raise UsageError()
        targets = [t for arg in rest for t in self.expand(arg)]
        for t in targets:
            if "r" in flags:
                subtree = self.d.search(t.dn, "(objectClass=*)", scope=SCOPE_SUB, attrs=["1.1"])
                subtree.sort(key=lambda e: len(split_dn(e.dn)), reverse=True)
                q = f"delete {self.rel(t.dn)} and {len(subtree) - 1} entries beneath it?" if len(subtree) > 1 else f"delete {self.rel(t.dn)}?"
                if "f" not in flags and not self.confirm(q):
                    continue
                for e in subtree:
                    self.d.delete(e.dn)
            else:
                if "f" not in flags and not self.confirm(f"delete {self.rel(t.dn)}?"):
                    continue
                self.d.delete(t.dn)
            print(f"deleted {self.rel(t.dn)}")
            if is_descendant(self.cwd, t.dn):
                self.cwd = parent_dn(t.dn)
        self.invalidate()

    do_delete = do_rm

    @command("mv <source> <destination>")
    def do_mv(self, args):
        """Rename an entry, or move it into an existing container."""
        if len(args) != 2:
            raise UsageError()
        src = self.resolve(args[0], must_exist=True)
        src_rdn = rdn_of(src)
        dst = self.resolve(args[1], bare_attr=rdn_attr(src_rdn))
        dst_entry = self.d.read(dst, ["objectClass"])
        if dst_entry is not None and not dn_equal(dst, src):
            new_rdn, new_parent = src_rdn, dst
        else:
            new_rdn, new_parent = rdn_of(dst), parent_dn(dst)
        superior = None if dn_equal(new_parent, parent_dn(src)) else new_parent
        self.d.rename(src, new_rdn, superior)
        self.invalidate()
        new_dn = join_dn(split_dn(new_rdn) + split_dn(new_parent))
        if dn_equal(self.cwd, src):
            self.cwd = new_dn
        print(f"{self.rel(src)} -> {self.rel(new_dn)}")

    do_move = do_mv

    @command("cp <source> <destination>")
    def do_cp(self, args):
        """Copy an entry (without system-generated attributes) to a new DN."""
        if len(args) != 2:
            raise UsageError()
        src = self.resolve(args[0], must_exist=True)
        entry = self.d.read(src, ["*"])
        dst = self.resolve(args[1], bare_attr=rdn_attr(rdn_of(src)))
        if self.d.exists(dst):
            dst = join_dn([rdn_of(src)] + split_dn(dst))
        new_rdn = rdn_of(dst)
        attrs = {k: v for k, v in entry.attrs.items() if k.lower() not in COPY_SKIP}
        ra = rdn_attr(new_rdn)
        attrs = {k: v for k, v in attrs.items() if k.lower() != ra.lower()}
        attrs[ra] = [rdn_value(new_rdn).encode()]
        self.d.add(dst, attrs)
        self.invalidate()
        print(f"{self.rel(src)} -> {self.rel(dst)}")

    do_copy = do_cp

    @command("passwd [-c] [target]")
    def do_passwd(self, args):
        """Set a password (defaults to your own account).

          -c   change rather than reset: prompts for the current password,
               which lets non-privileged users change their own password.
        AD requires an encrypted connection; the default NTLM/Kerberos sealing
        or --ldaps both work."""
        flags, rest = split_flags(args, "c")
        if len(rest) > 1:
            raise UsageError()
        if rest:
            dn = self.resolve(rest[0], must_exist=True)
        else:
            if not self.d.username:
                raise ValueError("not bound as a user; name a target")
            res = self.d.search(self.d.base, f"(sAMAccountName={self.d.username})", attrs=["1.1"]) if self.d.is_ad else []
            if not res:
                raise ValueError("could not find your own entry; name a target")
            dn = res[0].dn
        old = getpass.getpass("current password: ") if "c" in flags else None
        new = getpass.getpass(f"new password for {self.rel(dn)}: ")
        if getpass.getpass("again: ") != new:
            raise ValueError("passwords do not match")
        if self.d.is_ad:
            enc = lambda p: f'"{p}"'.encode("utf-16-le")  # noqa: E731
            if old is not None:
                changes = [("delete-values", "unicodePwd", [enc(old)]), ("add", "unicodePwd", [enc(new)])]
            else:
                changes = [("replace", "unicodePwd", [enc(new)])]
        else:
            if old is not None:
                changes = [("delete-values", "userPassword", [old.encode()]), ("add", "userPassword", [new.encode()])]
            else:
                changes = [("replace", "userPassword", [new.encode()])]
        self.d.modify(dn, changes)
        print("password updated")

    # -- environment ------------------------------------------------------

    @command("env")
    def do_env(self, args):
        """Show shell settings."""
        for k in sorted(self.env):
            print(f"{k}={self.env[k]}")
        print(f"# server={self.d.server} base={self.d.base} ad={int(self.d.is_ad)}")

    @command("setenv <name>=<value> | setenv <name> <value>")
    def do_setenv(self, args):
        """Change a shell setting.

          confirm   ask before destructive operations (1/0)
          decode    decode SIDs, GUIDs, timestamps and flags in cat/ls (1/0)
          sort      sort listings and attributes (1/0)
          debug     print tracebacks on errors (1/0)
          editor    editor command used by edit/create
          pagesize  LDAP paged-search page size (0 disables paging)"""
        if args and "=" in args[0]:
            k, v = args[0].split("=", 1)
            v = " ".join([v] + args[1:])
        elif len(args) >= 2:
            k, v = args[0], " ".join(args[1:])
        else:
            raise UsageError()
        if k == "pagesize":
            self.d.page_size = int(v)
        self.env[k] = v

    do_export = do_setenv

    @command("clear")
    def do_clear(self, args):
        """Clear the screen."""
        sys.stdout.write("\033[H\033[2J")
        sys.stdout.flush()

    def do_help(self, arg):
        """help [command]"""
        if arg:
            fn = getattr(self, "do_" + arg, None)
            if fn is None:
                print(f"no help for {arg}")
            else:
                print(fn.__doc__ or "")
            return
        print("commands (aliases in parentheses):")
        seen = {}
        for name in self.get_names():
            if not name.startswith("do_") or name == "do_EOF":
                continue
            fn = getattr(self, name)
            seen.setdefault(fn.__func__ if hasattr(fn, "__func__") else fn, []).append(name[3:])
        rows = []
        for fn, names in seen.items():
            usage = getattr(fn, "usage", None) or (fn.__doc__ or "").splitlines()[0]
            primary = usage.split()[0] if usage else names[0]
            aliases = sorted(n for n in names if n != primary)
            rows.append((primary, aliases, usage))
        for primary, aliases, usage in sorted(rows):
            alias = f"  ({', '.join(aliases)})" if aliases else ""
            print(f"  {usage}{alias}")

    def do_exit(self, arg):
        """exit the shell"""
        return True

    do_quit = do_exit

    def do_EOF(self, arg):
        if self.interactive:
            print()
        return True
