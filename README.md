# shelldap_ng

A shell-like interface for browsing and editing LDAP / Active Directory: a Python
rewrite of [shelldap](https://github.com/mahlonsmith/shelldap) that talks LDAP
through [impacket](https://github.com/fortra/impacket), so it does NTLM,
pass-the-hash and Kerberos binds with signing and sealing out of the box.

```
$ shelldap_ng -d corp.local -u alice -p 'Passw0rd!'
~ > ls
CN=Builtin/
CN=Computers/
CN=Users/
OU=Domain Controllers/
...
~ > cd Users
CN=Users > cat Domain\ Admins member
dn: CN=Domain Admins,CN=Users,DC=corp,DC=local
member: CN=Administrator,CN=Users,DC=corp,DC=local

CN=Users > grep -r (adminCount=1)
```

## Install

```
pipx install .        # or: pip install .
```

Requires Python 3.9+ and impacket 0.12+.

## Connecting

| option | meaning |
| --- | --- |
| `-d, --domain` | domain FQDN (required); also the default server and base DN |
| `-u, --username` | username; omit for an anonymous bind |
| `-p, --password` | password; prompted for if omitted |
| `-H, --hashes` | `[LMHASH:]NTHASH` for pass-the-hash |
| `-k, --kerberos` | Kerberos auth (uses `KRB5CCNAME` if set); add `--no-pass` with a ticket |
| `--aes-key` | AES key for Kerberos |
| `--simple` | simple bind instead of NTLM; use it for OpenLDAP and similar (`-u` may be a full DN) |
| `-s, --server` | server to connect to, if not the domain name |
| `--dc-ip` | IP to connect to, when the server name doesn't resolve |
| `--ldaps` | LDAPS on port 636 |
| `-b, --basedn` | base DN (default: the server's `defaultNamingContext`) |
| `--page-size` | paged-search page size (default 500, 0 to disable) |
| `-c CMD` | run a command and exit; repeat for several |
| `--debug` | impacket debug logging and tracebacks |

NTLM and Kerberos binds are signed and sealed, so password changes work
without LDAPS. Commands can also be piped in on stdin:
`echo 'search -l (servicePrincipalName=*)' | shelldap_ng -d corp.local -u alice -p ...`.

## Commands

Paths work like filesystem paths: `.`, `..`, `~` (the base DN), `-` (the previous
directory), RDNs (`CN=Users`), RDN chains (`CN=x,OU=y`), absolute DNs,
`/`-separated paths (`../OU=Sales/CN=bob`), and bare names matched against
children (`cd Users`). Put spaces in quotes or escape them with a backslash.
Tab completion works on commands and child entries.

| command | aliases | description |
| --- | --- | --- |
| `ls [-l] [-R] [path\|filter\|glob] [attr ...]` | `list`, `dir` | list children; `-l` adds the class, whenChanged and description; `-R` lists the whole subtree |
| `cd [path]` | `chdir` | change directory |
| `pwd` | | print the current DN |
| `cat [-r] <target> [attr ...]` | `show` | print entries as LDIF; AD SIDs, GUIDs, timestamps and UAC/group flags are decoded unless you pass `-r` |
| `grep [-r] [-l] <filter\|text> [attr ...]` | | search one level (`-r` for the subtree); a bare word searches the usual naming attributes |
| `search [-l] <filter\|text> [attr ...]` | | the same as `grep -r` |
| `find <text\|filter>` | | search the subtree below the current entry and print the full DN of each match; text matches part of a name, case-insensitively, and needs no quotes |
| `findlink [policy]` | | list the OUs, domain and sites whose `gPLink` applies a GPO, with link status and order; give the policy as a DN, a path or a GUID, or omit it to use the policy you're in |
| `edit <target>` | `vi` | edit an entry in `$EDITOR` as LDIF; the shell sends only the changes |
| `create <rdn> [objectClass ...]` | `touch` | create an entry from an editor template |
| `mkdir <name>` | | create an OU (`OU=`, the default) or container (`CN=`) |
| `rm [-r] [-f] <target ...>` | `delete` | delete entries; `-r` deletes the subtree, `-f` skips the confirmation prompt |
| `mv <src> <dst>` | `move` | rename an entry, or move it into an existing container |
| `cp <src> <dst>` | `copy` | copy an entry, leaving out system-generated attributes |
| `passwd [-c] [target]` | | reset a password (`unicodePwd` on AD); `-c` changes it with the old password instead |
| `inspect <class\|attr>` | | show the schema definition |
| `whoami` | `id` | show the bound account, its SID and its groups |
| `env`, `setenv k=v` | `export` | settings: `confirm`, `decode`, `sort`, `debug`, `editor`, `pagesize` |
| `clear`, `help [cmd]`, `exit` | `quit` | |

Targets of `cat`, `edit` and `rm` may also be globs (`CN=svc_*`) or filters
(`(objectClass=computer)`) over the current directory's children.

## Development

```
pip install -e '.[test]'
pytest
```

The tests run against an in-memory fake directory and need no LDAP server.

Note: `Directory.iter_search` implements its own search loop instead of calling
impacket's `LDAPConnection.search()`. impacket's version sends the request again
whenever a TCP read ends before `SearchResultDone`, which leaves stray replies on
the socket that then get mixed into the next request's results.
