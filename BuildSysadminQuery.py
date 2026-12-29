#!/usr/bin/env python3
"""
Build a bulked IS_SRVROLEMEMBER('sysadmin', ...) query from a usernames list.

Turns a plain one-per-line list of users/groups into a single SELECT that checks
the sysadmin flag for every principal at once (one row, one column per name).

Usage:
    python3 BuildSysadminQuery.py users.txt -d SHORTDN --compact
    python3 BuildSysadminQuery.py users.txt --domain SHORTDN
    cat users.txt | python3 BuildSysadminQuery.py - -d SHORTDN --alias full

Interpreting results:  1 = sysadmin, 0 = valid login but not sysadmin,
                       NULL = that name is not a login on the instance.
"""
import argparse, re, sys


def make_alias(user, mode):
    name = user.split('\\')[-1]                 # drop any DOMAIN\ for the label
    if mode == "first" and "." in name:
        name = name.split(".")[0]               # firstname.lastname -> firstname
    alias = re.sub(r"[^A-Za-z0-9_]", "_", name) # safe inside [ ... ]
    return alias or "col"


def qualify(user, domain):
    if "\\" in user:        # already DOMAIN\user -> leave as-is
        return user
    if not domain:          # no domain given -> bare name (local/SQL login)
        return user
    return f"{domain}\\{user}"


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("infile", help="usernames file (one per line), or - for stdin")
    ap.add_argument("-d", "--domain", default="",
                    help="domain/host to prefix, e.g. SHORTDN")
    ap.add_argument("--alias", choices=["first", "full"], default="first",
                    help="column label: 'first' name (default) or 'full' name")
    ap.add_argument("--compact", action="store_true",
                    help="emit on one line instead of one check per line")
    args = ap.parse_args()

    stream = sys.stdin if args.infile == "-" else open(args.infile, encoding="utf-8", errors="ignore")
    users = []
    for line in stream:
        u = line.strip()
        if u and not u.startswith("#"):
            users.append(u)
    if stream is not sys.stdin:
        stream.close()

    if not users:
        sys.exit("No usernames found.")

    seen, parts = {}, []
    for u in users:
        principal = qualify(u, args.domain).replace("'", "''")   # escape quotes
        alias = make_alias(u, args.alias)
        seen[alias] = seen.get(alias, -1) + 1                    # de-dup repeated labels
        if seen[alias]:
            alias = f"{alias}_{seen[alias]}"
        parts.append(f"IS_SRVROLEMEMBER('sysadmin','{principal}') [{alias}]")

    sep = ", " if args.compact else ",\n       "
    print("SELECT " + sep.join(parts) + ";")


if __name__ == "__main__":
    main()
