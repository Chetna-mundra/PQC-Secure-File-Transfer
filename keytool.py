import argparse
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from network import keystore, registry

KEYS_DIR = PROJECT_ROOT / "keys"
TRUSTED_SERVERS_DIR = KEYS_DIR / "trusted_servers"
AUTHORIZED_DIR = PROJECT_ROOT / "authorized_clients"


def fp_groups(key_id: str) -> str:
    """Fingerprint in readable groups, for comparing out of band."""
    return " ".join(key_id[i:i + 8] for i in range(0, 32, 8)) + " ..."


def confirm(question: str, assume_yes: bool) -> bool:
    if assume_yes:
        return True
    return input(f"{question} [y/N]: ").strip().lower() in ("y", "yes")


def show_new_identity(identity, note="") -> None:
    print(f"  name        : {identity.name} ({identity.role})")
    print(f"  key id      : {identity.key_id}")
    print(f"  valid until : {keystore.to_iso(identity.expires)}")
    print(f"  identity file to share (public): keys/{identity.name}/{identity.kid16}.identity.json")
    if note:
        print(note)


def warn_permissions() -> None:
    if not keystore.restrict_permissions(KEYS_DIR, is_dir=True):
        print("  [!] Could not restrict the keys folder to your user; check its permissions manually.")


# ----------------------------------------------------------------------------- creation
def cmd_create(role: str, name: str, valid_days) -> None:
    if keystore.list_keys(name, KEYS_DIR):
        raise SystemExit(f"'{name}' already has a key. To replace it use: python keytool.py rotate {name}")
    passphrase = keystore.get_passphrase(f"New passphrase for '{name}' (min {keystore.MIN_PASSPHRASE_LEN} chars): ",
                                         confirm=True)
    identity = keystore.create_identity(name, role, passphrase, keys_dir=KEYS_DIR, valid_days=valid_days)
    print(f"Created {role} key '{name}' (secret key stored encrypted).")
    show_new_identity(identity)
    warn_permissions()
    print("\nKeep the passphrase safe: there is no way to recover the key without it.")


def cmd_demo() -> None:
    if keystore.list_keys("server", KEYS_DIR) or keystore.list_keys("client", KEYS_DIR):
        raise SystemExit("Keys already exist in the keys folder. Remove them first, or use 'rotate' "
                         "to replace a key.")
    print("Creating a demo setup for ONE machine: a server key, a client key, and mutual trust.")
    passphrase = keystore.get_passphrase(
        f"One passphrase for both demo keys (min {keystore.MIN_PASSPHRASE_LEN} chars): ", confirm=True)
    server = keystore.create_identity("server", "server", passphrase, keys_dir=KEYS_DIR)
    client = keystore.create_identity("client", "client", passphrase, keys_dir=KEYS_DIR)
    registry.TrustStore(TRUSTED_SERVERS_DIR, "server").add(server.identity_file)
    registry.TrustStore(AUTHORIZED_DIR, "client").add(client.identity_file)
    print("\nServer key :", server.key_id)
    print("Client key :", client.key_id)
    print("Trusted    : the client trusts this server key, the server trusts this client key.")
    warn_permissions()
    print("\nStart the server and you will be asked for the passphrase.")


# ----------------------------------------------------------------------------- trust
def _load_identity_file(path: str) -> dict:
    try:
        return keystore.read_identity_file(path)
    except FileNotFoundError:
        raise SystemExit(f"File not found: {path}")


def cmd_trust(role: str, path: str, valid_days, overlap_days, assume_yes: bool) -> None:
    store = registry.TrustStore(AUTHORIZED_DIR if role == "client" else TRUSTED_SERVERS_DIR, role)
    obj = _load_identity_file(path)
    ev = store.evaluate(obj)
    rec = ev.record
    print(f"Identity file: {rec['name']} ({rec['role']}), algorithm {rec['algorithm']}")
    print(f"  key id      : {rec['key_id']}")
    print(f"  fingerprint : {fp_groups(rec['key_id'])}")
    print(f"  valid until : {rec['expires']}")
    if ev.rollover_verified:
        print(f"  This key is vouched for by the already-trusted key {rec['supersedes'][:16]}... "
              f"(rollover signature verified).")
        print(f"  The older key will stay valid for {overlap_days} more day(s), then stop working.")
    else:
        if rec["supersedes"]:
            print("  It claims to replace an older key that you do not currently trust, so it is "
                  "treated as a NEW key.")
        print("  Compare the fingerprint with the owner (call, message, in person) before accepting.")
    if not confirm(f"Trust this {role} key?", assume_yes):
        print("Cancelled.")
        return
    result = store.add(obj, valid_days=valid_days, overlap_days=overlap_days)
    print(f"Trusted. Valid until {result.entry['expires']}.")
    if result.old_entry:
        print(f"Older key {result.old_entry['key_id'][:16]}... now valid until {result.old_entry['expires']}.")


def cmd_revoke(role: str, selector: str, reason: str, assume_yes: bool) -> None:
    store = registry.TrustStore(AUTHORIZED_DIR if role == "client" else TRUSTED_SERVERS_DIR, role)
    matches = store.find(selector)
    print("This will revoke:")
    for e in matches:
        print(f"  {e['name']}  {e['key_id'][:16]}...  (currently {store.status(e)})")
    if not confirm("Revoke these keys? They stop working immediately.", assume_yes):
        print("Cancelled.")
        return
    changed = store.revoke(selector, reason)
    print(f"Revoked {len(changed)} key(s).")


# ----------------------------------------------------------------------------- rotation
def cmd_rotate(name: str, valid_days) -> None:
    rows = keystore.list_keys(name, KEYS_DIR)
    if not rows:
        raise SystemExit(f"No key found for '{name}'. Create one first.")
    role = rows[0]["role"]
    passphrase = keystore.get_passphrase(f"Passphrase of the CURRENT '{name}' key: ")
    old = keystore.load_identity(name, passphrase, keys_dir=KEYS_DIR, allow_expired=True)
    new_pass = keystore.get_passphrase(
        f"Passphrase for the NEW key (min {keystore.MIN_PASSPHRASE_LEN} chars): ", confirm=True)
    new = keystore.create_identity(name, role, new_pass, keys_dir=KEYS_DIR, valid_days=valid_days,
                                   supersedes=old, make_active=False)
    print(f"Created new {role} key for '{name}', vouched for by the old key {old.key_id[:16]}...")
    show_new_identity(new)
    if role == "client":
        print("\nNext steps:\n"
              "  1. Send the identity file above to the server administrator: python keytool.py approve <file>\n"
              "     (they can verify the rollover signature, so no out-of-band check is needed)\n"
              f"  2. When approved: python keytool.py activate {name} {new.key_id[:16]}\n"
              f"  3. After the overlap period: python keytool.py retire {name} {old.key_id[:16]}")
    else:
        print("\nNext steps:\n"
              "  1. Send the identity file above to every client: python keytool.py trust-server <file>\n"
              "  2. Restart the server so it loads the new key (it uses whichever key each client trusts).\n"
              "     Tip: use the SAME passphrase as the old key so the server can unlock both at startup.\n"
              f"  3. After the overlap period: python keytool.py activate {name} {new.key_id[:16]}\n"
              f"     then: python keytool.py retire {name} {old.key_id[:16]}")
    print("\nThe old key keeps working until its own expiry or until the overlap period ends.")


# ----------------------------------------------------------------------------- listing
def cmd_list() -> None:
    names = sorted(p.name for p in KEYS_DIR.iterdir()
                   if p.is_dir() and p.name not in keystore.RESERVED_NAMES) if KEYS_DIR.is_dir() else []
    print("== Your keys (secret keys are encrypted) ==")
    if not names:
        print("  none")
    for name in names:
        for row in keystore.list_keys(name, KEYS_DIR):
            state = "EXPIRED" if row["expired"] else "valid"
            flag = "  [active]" if row["active"] else ""
            print(f"  {name:<10} {row['role']:<7} {row['key_id'][:16]}...  {state}, until {row['expires']}{flag}")
    for title, directory, role in (("Trusted servers (this machine accepts)", TRUSTED_SERVERS_DIR, "server"),
                                   ("Trusted clients (this server accepts)", AUTHORIZED_DIR, "client")):
        print(f"\n== {title} ==")
        store = registry.TrustStore(directory, role)
        entries = store.entries()
        if not entries:
            print("  none")
        for e in entries:
            print(f"  {e['name']:<10} {e['key_id'][:16]}...  {store.status(e):<9} until {e['expires']}")


def cmd_activate(name: str, prefix: str) -> None:
    print("Now active:", keystore.activate(name, prefix, KEYS_DIR))


def cmd_retire(name: str, prefix: str, assume_yes: bool) -> None:
    if not confirm(f"Permanently delete key {prefix} of '{name}' from this machine?", assume_yes):
        print("Cancelled.")
        return
    print("Deleted key", keystore.retire(name, prefix, KEYS_DIR))


# ----------------------------------------------------------------------------- CLI
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Manage ML-DSA identity keys, trust and revocation.",
                                formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    sub = p.add_subparsers(dest="command", required=True)

    sub.add_parser("demo", help="one-machine demo: server key, client key, mutual trust")

    s = sub.add_parser("server", help="create the server's key")
    s.add_argument("--valid-days", type=int)

    c = sub.add_parser("client", help="create a client key")
    c.add_argument("name", nargs="?", default="client")
    c.add_argument("--valid-days", type=int)

    for cmd, text in (("approve", "trust a CLIENT key (run on the server)"),
                      ("trust-server", "trust a SERVER key (run on a client)")):
        a = sub.add_parser(cmd, help=text)
        a.add_argument("identity_file")
        a.add_argument("--valid-days", type=int, help="trust it for at most this many days")
        a.add_argument("--overlap-days", type=int, default=registry.DEFAULT_OVERLAP_DAYS,
                       help="rotation: how long the older key stays valid (default %(default)s)")
        a.add_argument("--yes", action="store_true", help="skip the confirmation question")

    for cmd, text in (("revoke-client", "revoke a client key or name (run on the server)"),
                      ("revoke-server", "revoke a trusted server key or name (run on a client)")):
        r = sub.add_parser(cmd, help=text)
        r.add_argument("selector", help="identity name, or at least 8 characters of a key id")
        r.add_argument("--reason", default="")
        r.add_argument("--yes", action="store_true", help="skip the confirmation question")

    ro = sub.add_parser("rotate", help="create a replacement key, vouched for by the current one")
    ro.add_argument("name")
    ro.add_argument("--valid-days", type=int)

    sub.add_parser("list", help="show keys and trust entries")

    ac = sub.add_parser("activate", help="choose which key signs by default")
    ac.add_argument("name")
    ac.add_argument("key_id")

    re_ = sub.add_parser("retire", help="delete an old key from this machine")
    re_.add_argument("name")
    re_.add_argument("key_id")
    re_.add_argument("--yes", action="store_true")
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "demo":
            cmd_demo()
        elif args.command == "server":
            cmd_create("server", "server", args.valid_days)
        elif args.command == "client":
            cmd_create("client", args.name, args.valid_days)
        elif args.command == "approve":
            cmd_trust("client", args.identity_file, args.valid_days, args.overlap_days, args.yes)
        elif args.command == "trust-server":
            cmd_trust("server", args.identity_file, args.valid_days, args.overlap_days, args.yes)
        elif args.command == "revoke-client":
            cmd_revoke("client", args.selector, args.reason, args.yes)
        elif args.command == "revoke-server":
            cmd_revoke("server", args.selector, args.reason, args.yes)
        elif args.command == "rotate":
            cmd_rotate(args.name, args.valid_days)
        elif args.command == "list":
            cmd_list()
        elif args.command == "activate":
            cmd_activate(args.name, args.key_id)
        elif args.command == "retire":
            cmd_retire(args.name, args.key_id, args.yes)
    except (keystore.KeystoreError, registry.TrustError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
