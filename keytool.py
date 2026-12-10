"""
keytool.py -- one-time ML-DSA identity key generation.

  python keytool.py server              -> keys/server.pk / keys/server.sk
  python keytool.py client alice        -> keys/alice.pk  / keys/alice.sk
  python keytool.py demo                -> everything for a single-machine demo:
        keys/server.*, keys/client.*, keys/trusted_server.pk (client's pinned copy)
        and authorized_clients/client.pk (server's allow-list entry)

Then:
  * copy keys/server.pk to every client (e.g. keys/trusted_server.pk)
  * copy keys/alice.pk into the server's authorized_clients/ folder
  * NEVER share or commit any *.sk file
"""
import shutil
import sys
from pathlib import Path
from network.auth import generate_identity, fingerprint

def main():
    if len(sys.argv) < 2 or sys.argv[1] not in ("server", "client", "demo"):
        print(__doc__); sys.exit(1)
    if sys.argv[1] == "demo":
        spk, _ = generate_identity("keys", "server")
        cpk, _ = generate_identity("keys", "client")
        shutil.copy("keys/server.pk", "keys/trusted_server.pk")
        Path("authorized_clients").mkdir(exist_ok=True)
        shutil.copy("keys/client.pk", "authorized_clients/client.pk")
        print("demo keys created")
        print("server fingerprint:", fingerprint(spk))
        print("client fingerprint:", fingerprint(cpk))
        return
    name = "server" if sys.argv[1] == "server" else (sys.argv[2] if len(sys.argv) > 2 else "client")
    pk, _ = generate_identity("keys", name)
    print(f"wrote keys/{name}.pk and keys/{name}.sk")
    print("public key fingerprint (SHA-256):", fingerprint(pk))

if __name__ == "__main__":
    main()
