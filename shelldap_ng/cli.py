"""Command-line entry point."""

from __future__ import annotations

import argparse
import getpass
import logging
import sys

from shelldap_ng import __version__


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="shelldap_ng",
        description="A shell-like interface for browsing and editing LDAP / Active Directory.",
    )
    auth = p.add_argument_group("authentication")
    auth.add_argument("-d", "--domain", required=True, help="domain (FQDN), e.g. corp.example.com")
    auth.add_argument("-u", "--username", default="", help="username (omit for an anonymous bind)")
    auth.add_argument("-p", "--password", default=None, help="password (prompted for if omitted)")
    auth.add_argument("-H", "--hashes", metavar="[LMHASH:]NTHASH", help="authenticate with NTLM hashes")
    auth.add_argument("-k", "--kerberos", action="store_true", help="use Kerberos (honours KRB5CCNAME)")
    auth.add_argument("--aes-key", default="", help="AES key for Kerberos")
    auth.add_argument("--no-pass", action="store_true", help="don't prompt for a password (with -k or anonymous)")
    auth.add_argument("--simple", action="store_true", help="use a simple bind instead of NTLM (SASL)")

    conn = p.add_argument_group("connection")
    conn.add_argument("-s", "--server", help="LDAP server hostname (default: the domain)")
    conn.add_argument("--dc-ip", help="IP address of the server, if its name doesn't resolve")
    conn.add_argument("--ldaps", action="store_true", help="connect with LDAPS (port 636)")
    conn.add_argument("-b", "--basedn", help="base DN (default: the server's defaultNamingContext)")
    conn.add_argument("--page-size", type=int, default=500, help="paged search size (0 to disable)")

    p.add_argument("-c", "--command", action="append", metavar="CMD",
                   help="run a command and exit (repeatable)")
    p.add_argument("--debug", action="store_true", help="verbose impacket logging and tracebacks")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.debug else logging.WARNING, format="%(levelname)s %(message)s")

    from shelldap_ng.connection import Directory, LDAPError
    from shelldap_ng.shell import Shell

    lmhash = nthash = ""
    if args.hashes:
        lmhash, _, nthash = args.hashes.rpartition(":")
    password = args.password
    if password is None:
        if args.username and not (args.hashes or args.no_pass or args.aes_key):
            password = getpass.getpass(f"password for {args.domain}\\{args.username}: ")
        else:
            password = ""

    try:
        directory = Directory(
            domain=args.domain,
            username=args.username,
            password=password,
            server=args.server,
            dc_ip=args.dc_ip,
            base=args.basedn,
            ldaps=args.ldaps,
            lmhash=lmhash,
            nthash=nthash,
            kerberos=args.kerberos,
            aes_key=args.aes_key,
            simple=args.simple,
            page_size=args.page_size,
        )
    except LDAPError as exc:
        print(f"bind failed: {exc.getErrorString() or exc}", file=sys.stderr)
        return 1
    except Exception as exc:
        if args.debug:
            raise
        print(f"connection failed: {exc}", file=sys.stderr)
        return 1

    interactive = not args.command and sys.stdin.isatty()
    shell = Shell(directory, interactive=interactive)
    if args.debug:
        shell.env["debug"] = "1"
    try:
        if args.command:
            for line in args.command:
                shell.onecmd(line)
        else:
            shell.cmdloop()
    finally:
        directory.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
