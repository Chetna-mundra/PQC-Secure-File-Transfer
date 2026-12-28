# PQC Secure File Transfer

An educational Python project demonstrating file transfer over TCP using custom **ML-KEM** (FIPS 203) for shared-secret establishment, custom **ML-DSA** (FIPS 204) for mutual authentication and file signatures, **HKDF-SHA256** for key derivation, and **AES-256-GCM** for authenticated encryption. Long-term signing keys are stored **encrypted**, expire, can be rotated without downtime, and can be revoked.

The project includes a terminal client/server, a Tkinter client GUI, a key-management tool, and a separate local cryptography demonstration. The network application uses **ML-KEM-768** and **ML-DSA-65**; the cryptographic modules also support ML-KEM-512/1024 and ML-DSA-44/87.

## Features

- Custom Python ML-KEM implementation: polynomial arithmetic, NTT, sampling, encoding, K-PKE, key generation, encapsulation, and decapsulation.
- Custom Python ML-DSA implementation (all three FIPS 204 parameter sets): key generation, signing (hedged or deterministic), verification, context strings, and the pre-hash variant HashML-DSA. Verified against the official NIST ACVP vectors.
- **Mutual authentication:** the server signs the handshake transcript and the client verifies it against its own list of trusted server keys; the client signs it too and the server checks its trust registry, before any file data is accepted.
- **Protected private keys:** secret keys are encrypted with a passphrase (scrypt + AES-256-GCM) and are never written to disk in clear.
- **Key lifecycle:** keys carry creation and expiry dates, can be rotated with an overlap period, and can be revoked. Revocations apply immediately, without restarting the server.
- **Signed files and receipts:** the client signs each file (HashML-DSA with SHA-512, filename included); the server verifies before saving and stores the signature beside the file; the server's success response carries a signature the client verifies.
- TCP file upload using four-byte length-prefixed messages.
- A fresh client ML-KEM key pair for each transfer.
- HKDF-SHA256 derivation of a 32-byte AES key, salted with the hash of the signed handshake transcript.
- AES-256-GCM encryption of the file and its SHA-256 digest.
- Authentication of file metadata through GCM associated data.
- Encrypted and authenticated server confirmation, with a matching SHA-256 check on the client.
- Filename validation, message-size limits, socket timeouts, and duplicate-filename handling.
- GUI file selection, editable host/port, a passphrase prompt, a five-stage status display, and a digest display.

## Project files

Keep the following paths in the repository. In particular, the networking files belong inside `network/`, because the application imports `network.client`, `network.protocol`, `network.auth`, `network.keystore` and `network.registry`.

| Path | Purpose |
| --- | --- |
| `mlkem.py` | ML-KEM implementation and a built-in key-agreement smoke test. |
| `mldsa.py` | ML-DSA (FIPS 204) implementation and a built-in sign/verify smoke test. |
| `keytool.py` | Key management: create keys, trust/approve, revoke, rotate, list. |
| `test_mldsa.py` | Verifies `mldsa.py` against the official NIST ACVP vectors plus tamper and property tests. |
| `test_keymgmt.py` | Tests encrypted key storage, expiry, rotation, trust registry, revocation and real transfers. |
| `network/__init__.py` | Marks `network` as a package (may be empty). |
| `network/protocol.py` | TCP framing and exact-length receiving helpers. |
| `network/auth.py` | Protocol-level ML-DSA helpers: handshake transcript, client authentication, file signatures, receipts. |
| `network/keystore.py` | Encrypted private-key files, identity records, expiry, rotation, activation. |
| `network/registry.py` | Trust registry: approval, expiry, revocation, rotation overlap. |
| `network/client.py` | Unlocks the client key, authenticates, signs, encrypts and uploads one file, and verifies the response. |
| `network/server.py` | Unlocks the server key(s), authenticates the client, receives and verifies a file, and saves it. |
| `app_gui.py` | Tkinter interface that calls the networking client. |
| `integration.py` | In-process ML-KEM and AES-GCM message demonstration; does not use TCP or ML-DSA. |
| `.gitignore` | Excludes Python/environment artifacts, received file contents, downloaded test vectors, and all key material. |
| `README.md` | Setup, usage, and project documentation. |
| `keys/` | Created by `keytool.py`: your encrypted keys (`keys/<name>/`) and, on a client, the server keys it trusts (`keys/trusted_servers/`). **Never commit.** |
| `authorized_clients/` | Server side: one JSON file per trusted client key. **Never commit.** |
| `received_files/` | Created automatically by the server for received files and their `.sig.json` signature records. |

Make sure `.gitignore` contains:

```text
keys/
*.sk
authorized_clients/
acvp_cache/
```

## Setup

Use Python 3 with `pip` and virtual-environment support; Python 3.10 or newer is a suitable starting point. Tkinter and a desktop display are needed only for the GUI. The only third-party Python dependency imported by these files is `cryptography`.

Open a terminal in the repository root—the folder containing `mlkem.py`, `mldsa.py` and `app_gui.py`. If cloning the repository:

```bash
git clone https://github.com/Chetna-mundra/PQC-Secure-File-Transfer.git
cd PQC-Secure-File-Transfer
```

If your clone has a different folder name, enter that folder instead. If you already have the project locally, skip cloning.

### Windows PowerShell

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install cryptography
```

If PowerShell blocks activation, use the environment's Python directly; no execution-policy change is necessary:

```powershell
.\.venv\Scripts\python.exe -m pip install cryptography
```

In that case, replace `python` in subsequent commands with `.\.venv\Scripts\python.exe`.

### macOS / Linux

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install cryptography
```

For every new terminal, enter the project folder and activate the same environment again.

To check GUI support:

```bash
python -m tkinter
```

A small test window should open. If Tkinter is missing, install the Tcl/Tk support for your Python distribution. On Debian/Ubuntu with the system Python, this is typically supplied by `python3-tk`. Tkinter is not installed with `pip install tkinter`.

No `requirements.txt` is included in this version, so install `cryptography` directly as shown above.

### Key setup (required once)

The server will not start, and the client will not connect, until keys exist and are trusted. For **both sides on one computer**, run from the repository root:

```bash
python keytool.py demo
```

It asks for a passphrase (at least 10 characters) and creates a server key, a client key, and the mutual trust between them:

| Created | Where | Meaning |
| --- | --- | --- |
| `keys/server/<id>.key` and `.identity.json` | server | the server's signing key (encrypted) and its public identity file |
| `keys/client/<id>.key` and `.identity.json` | client | the client's signing key (encrypted) and its public identity file |
| `keys/trusted_servers/<id>.json` | client | the client trusts this server key |
| `authorized_clients/<id>.json` | server | the server trusts this client key |

`<id>` is the first 16 characters of the key id (the SHA-256 of the public key). **Remember the passphrase: it cannot be recovered.** For two computers, see [Run between two laptops](#run-between-two-laptops). `keytool.py demo` refuses to run if keys already exist; use `rotate` to replace a key.

## Run on one laptop

Start with a small, non-sensitive text file. Both the server and client use `127.0.0.1:5000` by default. This address means the same computer. Make sure you have run `python keytool.py demo` first.

### 1. Start the server

In terminal 1, from the repository root:

```bash
python network/server.py
```

The server asks for its key passphrase, then prints its ML-DSA parameter set, its key(s) with their expiry dates (with a warning when one expires within 14 days), and the number of trusted client keys, then waits for:

```text
[+] Waiting for client...
```

### 2. Send a file using the GUI

In terminal 2, from the same repository root:

```bash
python app_gui.py
```

1. Leave **Host** as `127.0.0.1` and **Port** as `5000`.
2. Click **Browse File** and select a file.
3. Click **Encrypt, Sign & Send File** and enter your client key passphrase when asked. The passphrase is kept in memory for the rest of the session; a wrong one is discarded.
4. Wait for the success dialog and verified hash.
5. Open `received_files/` in the server's project folder to find the received file and its `.sig.json` record.

The GUI is a client only: launching it does not start a server. Its five stage badges (Connect, ML-KEM, ML-DSA, AES-GCM, Check Hash) summarize the transfer after it completes; they are not a live byte-progress indicator. Detailed network logs appear in the terminal that launched the GUI. The GUI uses the default client identity `client`.

### Alternative: send from the terminal

With the server waiting, use:

```bash
python network/client.py "path/to/your/file.txt"
```

You are asked for the client key passphrase. For example, on Windows:

```powershell
python network/client.py "C:\Users\YourName\Documents\sample.txt"
```

Quote paths containing spaces. A successful transfer prints:

```text
TRANSFER SUCCESSFUL
[OK] FILE INTEGRITY VERIFIED
[OK] SERVER RECEIPT SIGNATURE VERIFIED (ML-DSA-65)
```

For unattended runs you can set the environment variable `PQC_KEY_PASSPHRASE` instead of typing the passphrase. This is convenient but less safe, because the passphrase then sits in the process environment; do not use it for anything valuable.

**The default server handles one connection and then exits**, including after a failed transfer attempt (such as a failed authentication). Restart it before the next transfer, or run the persistent mode below.

### Keep the server running

```bash
python -c "from network.server import start_server; start_server(once=False)"
```

This accepts successive connections, processing one at a time. Stop it with `Ctrl+C` in the server terminal. Each client connection uploads one file. The server's keys are unlocked once at startup, but the client registry is read again for every connection, so approvals and revocations take effect without a restart.

If a filename already exists, the server saves a numbered alternative such as `sample (1).txt` instead of overwriting it. It tries suffixes through `(100)` before reporting an error. Each saved file gets a matching `<name>.sig.json` record.

## Run between two laptops

Install the project and dependencies on both computers and connect them to the same trusted local network. Secret keys never leave the laptop that created them; what you copy between laptops are the small **public identity files**.

### Key setup for two laptops

Do this once, **before** the first transfer.

1. **Create the keys.**
   - Receiving laptop (server): `python keytool.py server`
   - Sending laptop (client): `python keytool.py client`

   Each command asks for a new passphrase and prints the key id.

2. **Make the client trust the server.** Copy the server's identity file (`keys/server/<id>.identity.json`) to the sending laptop, then run there:
   ```bash
   python keytool.py trust-server path/to/<id>.identity.json
   ```
   The tool shows the key's **fingerprint** (the first 32 characters of its key id). Compare it with the beginning of the key id that `keytool.py server` printed on the server laptop (read it out, check in person, or use a channel you trust) **before** answering `y`. This protects against someone swapping the file while you copy it.

3. **Make the server trust the client.** Copy the client's identity file (`keys/client/<id>.identity.json`) to the receiving laptop, then run there:
   ```bash
   python keytool.py approve path/to/<id>.identity.json
   ```
   Again compare the fingerprint before confirming.

4. Check with `python keytool.py list` on each laptop.

`python keytool.py client` creates the default identity `client`, which the GUI uses. To use another identity from the terminal, create it with `python keytool.py client alice` and call `send_file(..., identity='alice')`.

### Start the transfer

On the receiving laptop, run:

```bash
python -c "from network.server import start_server; start_server(host='0.0.0.0', port=5000, once=False)"
```

`0.0.0.0` tells the server to listen on all local IPv4 interfaces. It is not the address to type into the client.

Find the receiving laptop's local IPv4 address—for example, with `ipconfig` on Windows. On the sending laptop, open the GUI and set **Host** to that address, such as `192.168.1.20`, and **Port** to `5000`.

For a terminal transfer to a custom address:

```bash
python -c "from network.client import send_file; send_file('sample.txt', host='192.168.1.20', port=5000)"
```

Replace the example address and filename with your own. The regular `network/client.py` command accepts only the file path; it has no `--host` or `--port` options. `send_file` also accepts optional `identity`, `passphrase`, `keys_dir`, `trusted_servers_dir` and `key_id` arguments.

Allow inbound TCP connections to the chosen port on the receiving laptop's firewall for the trusted/private network. Received files are stored on the receiving laptop. Guest Wi-Fi or client isolation may prevent the laptops from communicating.

## Key management

### How keys are stored

- `keys/<name>/<id>.key` holds the secret key **encrypted** with AES-256-GCM. The encryption key comes from your passphrase through scrypt (32 MiB of memory, so guessing is slow). The key file's header (name, role, expiry date) is authenticated, so editing an expiry date in the file makes it unusable instead of extending it.
- `keys/<name>/<id>.identity.json` is the **public** identity record: name, role, public key, creation and expiry dates, signed by its own key (proof that its owner holds the secret key). This is the file you share.
- `keys/<name>/active` names the key used for signing by default.
- Defaults: client keys are valid for 90 days and server keys for 365 days (`--valid-days` overrides). Passphrases must be at least 10 characters. On Linux/macOS the key files are restricted to your user (mode 600/700); on Windows the tool restricts them with `icacls`, on a best-effort basis.

### Who is trusted

- **The server** trusts the clients listed in `authorized_clients/` (one JSON file per key). **Each client** trusts the servers listed in `keys/trusted_servers/`.
- An entry is accepted only while its status is *active*, it has not expired, and it matches the key presented. The server reads its registry from disk for every connection, so `revoke-client` takes effect on the next connection.
- Rejected clients are told only "Client authentication failed"; the precise reason (unknown, revoked, expired) appears only in the server's log.

### Everyday commands

```bash
python keytool.py list                              # your keys, trusted servers, trusted clients
python keytool.py approve <identity file>           # server: trust a client key
python keytool.py trust-server <identity file>      # client: trust a server key
python keytool.py revoke-client <name or key id>    # server: stop trusting a client
python keytool.py revoke-server <name or key id>    # client: stop trusting a server
```

Use `--yes` to skip confirmation questions in scripts. `--valid-days N` on `approve`/`trust-server` caps how long a key is trusted, whatever its own expiry says.

### Rotating a key with an overlap period

Rotation creates a replacement key that is **vouched for by the old one**, so the other side can accept it without a new out-of-band fingerprint check, and the old key keeps working for a few more days so nothing breaks.

Client key:

```bash
python keytool.py rotate client                          # asks for the OLD passphrase, then a NEW one
python keytool.py approve <new identity file>            # on the server; verifies the rollover signature
python keytool.py activate client <new key id>           # start signing with the new key
python keytool.py retire client <old key id>             # later: delete the old key from this laptop
```

On `approve`, the old client key's trust is shortened to the overlap period (default 7 days, `--overlap-days N`), after which only the new key works.

Server key:

```bash
python keytool.py rotate server
python keytool.py trust-server <new identity file>       # on EVERY client
# restart the server so it loads both keys
python keytool.py activate server <new key id>           # after the overlap period
python keytool.py retire server <old key id>             # then delete the old key
```

The server can hold several keys at once. Each client tells the server which server keys it trusts, and the server signs with the newest one the client listed, so clients that have not yet trusted the new key keep working with the old one. Use the **same passphrase** for the old and new server keys so the server can unlock both at startup; a key with a different passphrase is skipped with a warning.

### If a key is stolen

**Do not rotate: revoke.** Rotation lets the holder of the old key introduce a successor, so a thief with the old key could do the same.

- Stolen **client** key: on the server run `python keytool.py revoke-client <name>`. It stops working on the next connection.
- Stolen **server** key: a stolen key cannot announce its own revocation, so every client must remove it: `python keytool.py revoke-server <name>`, then create and trust a new server key. This is the main weakness of the design; the proper fix is an offline administrative key that signs identities, which is future work.

Past transfers stay confidential either way, because each session's AES key comes from a fresh ML-KEM exchange and the signing keys play no part in it. What a stolen key allows is impersonation from that moment on.

### Limits of this scheme

- A weak passphrase can still be guessed offline, even with scrypt. Malware running while a key is unlocked can use it; Python cannot reliably erase secrets from memory.
- The registry folders (`authorized_clients/`, `keys/trusted_servers/`) are protected only by file permissions: anyone who can write there can add trusted keys. Keep them writable only by the administrator.
- Expiry uses each machine's clock. A wrong system date weakens it.
- Revocation is local: each server or client keeps its own list. There is no central revocation list.

## Local cryptography demo

To demonstrate key agreement and message encryption without a running server:

```bash
python integration.py
```

Enter a message, or press Enter for the default message. The script generates ML-KEM-768 keys, compares the encapsulated and recovered secrets, encrypts/decrypts the message, and compares SHA-256 hashes.

This script runs entirely in one process and does not use ML-DSA or the key store. It uses the shared secret directly as an AES key and reuses the local AES object for decryption; the network application instead derives its AES key with HKDF. It also prints short shared-secret previews for demonstration, so avoid publishing its logs as real-session diagnostics.

To try ML-DSA on its own:

```bash
python mldsa.py
```

It generates keys, signs and verifies a message for each parameter set, checks that a tampered message is rejected, and prints the key/signature sizes and timings.

## How the network transfer works

1. **Unlock and select:** the client decrypts its key with the passphrase and loads the server keys it currently trusts (not expired, not revoked). The server decrypts its key(s) at startup.
2. **Client hello:** the client creates an ML-KEM-768 encapsulation key and private decapsulation key, and sends the encapsulation key, a random 32-byte nonce, and the ids of the (up to eight) server keys it trusts.
3. **Server hello:** the server picks the newest of its unexpired keys that the client listed, encapsulates to produce a 32-byte shared secret and an ML-KEM ciphertext, builds a *transcript* (protocol version, both nonces, the ML-KEM public key, the ciphertext, its own ML-DSA public key, and the client's key-id list), signs it with ML-DSA, and sends its nonce, the id of the key it used, the ciphertext and the signature. If it has no key the client trusts, it sends a short unauthenticated notice and the client reports that clearly.
4. **Server authentication:** the client finds the named key **in its own trusted list** (never taking a key from the peer), builds the same transcript and verifies the signature. If it is invalid, the client aborts before using anything else. Because the client's key-id list is part of the signed transcript, an attacker who removes ids from it to force an older key is detected.
5. **Client decapsulation and key derivation:** the client recovers the shared secret; both sides derive a 32-byte AES key using HKDF-SHA256, with the SHA-256 hash of the transcript as salt and `info=b"PQC-Secure-File-Transfer"`.
6. **Client authentication:** the client signs a message containing the transcript hash and its public key, and sends it AES-GCM-encrypted. The server checks that the key is in `authorized_clients/` and is active and unexpired, then verifies the signature, and replies `AUTH_OK`. This happens before any file data is accepted.
7. **File signing:** the client computes a SHA-512 digest over the filename and file bytes and signs it with HashML-DSA.
8. **File encryption:** the client computes SHA-256 and encrypts `digest || file_bytes` using AES-256-GCM with a random 12-byte nonce. JSON metadata contains the filename, encrypted payload size, and nonce. Its exact bytes are supplied as associated data, so the metadata is authenticated but remains visible on the network. The file signature is then sent as a separate AES-GCM-encrypted message.
9. **Server verification:** the server validates metadata and sizes, authenticates/decrypts the payload, checks the SHA-256 digest, verifies the ML-DSA file signature, and saves the file (plus a `<name>.sig.json` record) only after all those checks succeed.
10. **Signed confirmation:** the server sends an AES-GCM-protected JSON result using a fresh random nonce and response-specific associated data. It includes an ML-DSA receipt signature over the transcript, the file digest and the status. The client checks the success status, the returned digest, and the receipt signature.

Signature policy: the handshake and receipt use pure ML-DSA (small, fixed-size messages); files use HashML-DSA with SHA-512; each purpose has its own context string, so a signature made for one purpose cannot be reused for another. The protocol version is `PQC-FT/2`; clients and servers from before key management (version 1) cannot talk to it, so update both sides together.

Each TCP message has a four-byte unsigned big-endian length followed by the message body. File data is sent as one encrypted message, not as independently encrypted chunks.

### The signature record

Next to each received file the server writes `<name>.sig.json`, containing the signed filename, the SHA-512 digest, the algorithm and context strings, the client's name and key fingerprint, and the signature (hex). This lets you re-verify the file later against the client's public key.

## Configuration and limits

| Setting | Current value / behavior |
| --- | --- |
| Default address | `127.0.0.1` |
| Default TCP port | `5000` |
| Network ML-KEM parameter set | `ML-KEM-768` |
| Network ML-DSA parameter set | `ML-DSA-65` (set by `DSA` in `network/auth.py`) |
| Key passphrase | at least 10 characters; scrypt N=2^15, r=8, p=1 |
| Default key validity | client 90 days, server 365 days |
| Rotation overlap (default) | 7 days (`--overlap-days`) |
| Server key expiry warning | 14 days before expiry |
| Server keys a client may offer | up to 8 |
| Maximum original file size | 100 MiB = 104,857,600 bytes |
| Maximum metadata size | 4 KiB |
| Maximum response envelope size | 64 KiB |
| Socket timeout | 30 seconds on client socket operations and accepted server connections |
| AES key / nonce / tag | 32 / 12 / 16 bytes |
| Encrypted file payload size | Original file size + 32-byte digest + 16-byte GCM tag |
| Server hello size | 32-byte nonce + 32-byte key id + 1,088-byte ciphertext + 3,309-byte signature |
| Output directory | `received_files/` beneath the server project root |
| Default server lifetime | One connection (`once=True`) |

File contents are read and encrypted in memory, so memory use can be substantially larger than the file itself. The server waits for an initial connection without the accepted-connection timeout.

The `MLKEM` class supports the following sizes:

| Parameter set | Encapsulation key | Decapsulation key | Ciphertext | Shared secret |
| --- | ---: | ---: | ---: | ---: |
| ML-KEM-512 | 800 bytes | 1,632 bytes | 768 bytes | 32 bytes |
| ML-KEM-768 | 1,184 bytes | 2,400 bytes | 1,088 bytes | 32 bytes |
| ML-KEM-1024 | 1,568 bytes | 3,168 bytes | 1,568 bytes | 32 bytes |

The `mldsa.py` module supports the following sizes:

| Parameter set | Public key | Secret key | Signature |
| --- | ---: | ---: | ---: |
| ML-DSA-44 | 1,312 bytes | 2,560 bytes | 2,420 bytes |
| ML-DSA-65 | 1,952 bytes | 4,032 bytes | 3,309 bytes |
| ML-DSA-87 | 2,592 bytes | 4,896 bytes | 4,627 bytes |

The network protocol does not negotiate a parameter set. Changing ML-KEM requires matching changes to `PARAMETER_SET` in both client and server; changing ML-DSA requires editing `DSA` in `network/auth.py` on both sides **and creating new keys**, because existing key files are tied to one parameter set. GUI labels for ML-KEM currently assume ML-KEM-768; the ML-DSA label follows `auth.DSA`.

## Testing

Run the built-in smoke tests and the test suites:

```bash
python mlkem.py
python mldsa.py
python test_mldsa.py        # NIST ACVP vectors for ML-DSA (downloads them on first run; ~30 s)
python test_keymgmt.py      # key storage, expiry, rotation, registry, revocation, real transfers (under a minute)
python test_keymgmt.py --quick    # skip the end-to-end transfers
```

`mlkem.py` checks one randomly generated key-agreement round trip for each parameter set and prints `shared keys match` with the key/ciphertext sizes. `mldsa.py` signs and verifies a message for each parameter set and checks that a tampered message is rejected.

**ML-DSA conformance:** `test_mldsa.py` runs the official NIST ACVP key generation, signature generation and signature verification vectors for ML-DSA-44/65/87 (the optional external-mu interface is not implemented or tested), plus tamper and property tests. The ML-KEM module has no independent conformance suite here.

**Key management:** `test_keymgmt.py` works in temporary folders and never touches your real keys. It checks that secret keys never appear in clear in any file, that wrong passphrases and any modification of a key file (including its expiry date) are detected, that expired, revoked and unknown keys are rejected, that rotation overlap works and forged rollover statements are refused, and the `keytool.py` commands. Its end-to-end part runs real transfers: a normal transfer, wrong passphrases, an unapproved client, a revoked client, a client key trusted for only one day, a revocation applied to a **running** server, a rogue server, server key rotation with clients on old and new keys, a client with no common key, and a man-in-the-middle that strips key ids from the client hello or alters the ML-KEM key.

For a manual end-to-end check:

1. Run `python keytool.py demo`, start the server, and upload a small text file.
2. Confirm the client reports successful integrity and receipt-signature verification.
3. Open the received file and compare it with the original; check that `<name>.sig.json` exists beside it.
4. Repeat with a binary file and an empty file.
5. Send the same filename again and check that the original received file is preserved.
6. Try a nonexistent input path and confirm the client reports an error.
7. Run `python keytool.py revoke-client client` while the server is running, send again, and confirm "Client authentication failed" without restarting the server.
8. Enter a wrong passphrase in the GUI and confirm it reports "Wrong passphrase" and asks again next time.

When key management was added, the suites passed in a Linux environment, using the project's `mlkem.py`, and a run with `keytool.py demo`, the server script and the client script as separate processes succeeded. The Windows permission step (`icacls`), the GUI dialog (only checked to compile), two-computer networking, large-file limits, and other adversarial cases were not tested. There is no automated test of the GUI.

## Troubleshooting

| Problem | What to check |
| --- | --- |
| `No module named cryptography` | Activate the correct environment and run `python -m pip install cryptography`. |
| `No module named network`, `mlkem` or `mldsa` | Check file names and directory placement; run commands from the repository root. |
| `No key found for identity ...` / `No server key found` | Create keys first: `python keytool.py demo` (one laptop) or follow the two-laptop key setup. This is also what you see if you still have the old key layout (see the row about old key files below). |
| `Wrong passphrase, or the key file has been modified` | Retype the passphrase. If it is right, the key file was changed or is damaged; restore it from a backup or create a new key. |
| `... key ... expired on ...` | Run `python keytool.py rotate <name>`. If the message says a newer key exists, run `python keytool.py activate <name> <key id>` instead. |
| `No valid trusted server key ...` (client) | Run `python keytool.py trust-server <server identity file>`. Expired or revoked server keys are ignored. |
| `The server has no unexpired key that this client trusts` | The server's key was rotated or expired. Get its new identity file and run `trust-server`. |
| `Server authentication failed` | The server signed with a key the client does not trust, or someone is intercepting the connection. Check fingerprints. |
| `Client authentication failed` | On the server: is the client key in `python keytool.py list`, active and unexpired? The server log says exactly why. Run `approve` for a new key. |
| `File signature verification failed` | The file or filename changed in transit, or the signing key does not match the authenticated client. |
| Old files such as `keys/server.sk`, `keys/trusted_server.pk` or `authorized_clients/*.pk` | Keys from before key management are not supported (and were unencrypted). Delete the old `keys/` and `authorized_clients/` folders and run `python keytool.py demo`. |
| Passphrase prompt does not appear or is not hidden | Run in a normal terminal, or set `PQC_KEY_PASSPHRASE` for the session. |
| Key or signature size errors | Both sides must use the same ML-DSA parameter set; create new keys after changing `DSA`. |
| Connection refused / Windows error 10061 | Start the server first. Restart it after its default single connection. Check host and port. |
| Address already in use / Windows error 10048 | Stop the existing server, or choose another port on both ends. |
| Timeout | Check the receiving IP, firewall, Wi-Fi isolation, and whether both programs are still running. |
| File not found | Use a valid path and quote it if it contains spaces. |
| File exceeds maximum allowed size | Choose a file no larger than 100 MiB. |
| Filename rejected | Use a simple filename without path separators, reserved device names, or a trailing space/period. |
| Decryption/authentication failed | Check that both sides use matching project versions and parameter sets; retry with an unmodified file/connection. |
| Tkinter missing or no display | Install Tk support and run in a desktop session, or use the terminal client. |

## Security scope and current limitations

- **Identity relies on manually distributed public keys.** There is no certificate authority. A stolen server key cannot announce its own revocation; every client must remove it by hand. Verify fingerprints out of band when you first trust a key.
- **Stolen keys allow impersonation until revoked.** Passphrase encryption protects a copied key file, not a key that is unlocked in memory. Past transfers stay confidential because the session key comes from an ephemeral ML-KEM exchange.
- **Signatures bind content and filename, not time or recipient.** The file signature covers the filename and file bytes only. The handshake signatures are bound to a single session through the transcript. There is no application-level replay protection beyond that.
- **The custom ML-KEM and ML-DSA implementations are educational.** They have not been independently audited, certified, or demonstrated to be constant-time. ML-DSA matches the NIST test vectors listed above.
- **Metadata is visible.** The filename, nonce, and encrypted size are transmitted in plaintext and authenticated as associated data.
- **Received files are plaintext on disk.** Transfer encryption does not provide encryption at rest. Signature records (`.sig.json`) are stored beside them.
- **Authorization is all-or-nothing.** Any trusted client can upload; there are no per-user permissions or quotas. Keep the server within a controlled demonstration environment.
- **Transfers are one-way, one at a time, and memory-buffered.** This version has no download command, resume support, streaming encryption, or parallel connection handling.
- **The GUI is a demonstration interface.** It updates Tkinter widgets from the main thread and keeps the key passphrase in memory for the session, but it does not receive live per-stage callbacks: stage badges are filled in after `send_file` returns.

Future work includes an offline administrative signing key (certificate-style identities), central revocation, hardware-backed keys, replay protection with persistent transfer IDs, concurrent connection handling with per-client quotas, streaming/chunked transfers with resume, encrypted filenames and sizes, encryption at rest, ML-KEM test vectors, and live GUI progress callbacks.

## Development workflow

Use `mlkem` and `networking` for component work, `mldsa` for signature/authentication and key-management work, `integration` for combining and testing changes, and `main` for the reviewed project version. After testing the combined system, merge `integration` into `main` through a pull request. Later changes to `integration` require another merge before they appear on `main`.

Received file contents and all key material (`keys/`, `*.sk`, `authorized_clients/`) must stay out of version control; check `git status` before every commit. If a secret key is ever committed, treat it as compromised, revoke it, and create a new one. No license file is included in the supplied project; choose and add a license before making reuse permissions explicit.
