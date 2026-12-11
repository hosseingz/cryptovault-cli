# CryptoVault CLI

CryptoVault CLI is a lightweight, local-first secure backup and credential manager. It allows you to store heavily nested data structures inside an encrypted file while interacting with them seamlessly through a terminal interface that mimics a standard Linux shell (`cd`, `ls`, `mkdir`, `rm`, `find`).

Data is decrypted strictly into RAM during runtime and is never leaked to the disk in plaintext.

---

## 🔒 Security Architecture

* **Key Derivation (Memory-Hard Scrypt):** V2 vaults derive keys using `scrypt` ($N=131,072$, $r=8$, $p=1$, requiring $pprox 128\text{ MB}$ RAM per attempt) to defeat GPU/ASIC brute-force attacks. Backward compatibility for legacy V1 vaults (PBKDF2HMAC SHA-256 with 600,000 iterations) is maintained with automatic upgrade on save.
* **Encryption:** Authenticated symmetric encryption via AES-128 in CBC mode with a SHA-256 HMAC (Fernet specification) prepended with a magic format header (`CRP2`).
* **Salt Rotation:** A fresh, random 16-byte salt (`os.urandom`) is generated on every single save operation to mitigate cryptographic wear and replay attacks.
* **Brute-Force & Timing Defense (Interactive Only):** Interactive authentication enforces a minimum constant-time floor (0.5s), exponential cooldown backoff ($1\text{s}, 2\text{s}, 4\text{s}, \dots$), and a hard lockout after 5 consecutive failed attempts (`max_login_attempts = 5`). This protects interactive CLI sessions only and does **not** prevent offline brute-force attacks against a copied `.crp` file—offline defense relies primarily on a strong, high-entropy Master Password combined with memory-hard `scrypt`.
* **Metadata & Timestamp Tracking:** Value nodes transparently track ISO-8601 creation and modification timestamps (`created_at`, `updated_at`) inside isolated metadata containers.
* **Destructive Operation Friction:** Structural deletions enforce explicit validation mechanisms based on node depth and type (`YES` vs `DELETE_ALL`) to prevent accidental data loss.
* **Encrypted Subtree Import / Export:** Subtrees can be exported into standalone encrypted files protected with independent passphrases and imported securely into other vaults without exposing plaintext data to disk.
* **Dirty State Protection:** In-memory changes are continuously tracked (`has_unsaved_changes`) to prevent unintended data loss when terminating the session without persisting changes.
* **Zero-Risk Password Migration:** Re-keying exports active RAM state to an entirely new encrypted database container, ensuring existing vaults remain intact if an issue arises.
* **CSPRNG Password Generation:** Employs the OS-level cryptographically secure pseudo-random number generator (`secrets` module) ensuring non-deterministic entropy across letters, numbers, and symbols.

---

## 🛠️ Requirements & Installation

To minimize the external attack surface and ensure cross-platform portability, CryptoVault relies on Python's standard library along with industry-standard cryptographic and clipboard utilities.

### Prerequisites
- Python 3.7+

### Installation & Setup

It is highly recommended to install the dependencies inside an isolated virtual environment (`venv`) to prevent conflicts with global system packages.

1. Clone the repository to your local machine:

```bash
git clone [https://github.com/hosseingz/cryptovault-cli.git](https://github.com/hosseingz/cryptovault-cli.git)
cd cryptovault-cli

```

2. Create and activate a virtual environment:

* **Linux / macOS:**

```bash
python3 -m venv venv
source venv/bin/activate
```

* **Windows (Command Prompt):**

```cmd
python -m venv venv
venv\Scripts\activate.bat
```

* **Windows (PowerShell):**

```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
```

3. Install the required dependencies (`cryptography`, `pyperclip`):

```bash
pip install --upgrade pip
pip install -r requirements.txt
```

---

## 🚀 Usage

To run the application, execute the main script while providing the database filename as an argument.

> 💡 **Note:** You do not need to type the extension manually. The CLI automatically appends `.crp` if it is omitted.

```bash
# Ensure your virtual environment is active before running
python main.py my_vault
```

If the specified file (e.g., `my_vault.crp`) does not exist, the CLI will initialize a clean, empty database architecture in memory, ready to be populated and committed to disk.

### CLI Command Reference

Once authenticated, you can traverse and manipulate your data tree using the following commands:

| Command | Syntax | Description |
| --- | --- | --- |
| `ls` | `ls [--tree \| --tr] [-m \| --mask]` | Lists indexed directories `[DIR]` and values `[VAL]` at current path. Use `--tree` or `--tr` to render recursive tree hierarchy; add `-m` or `--mask` to mask values in tree view. |
| `cd` | `cd <path>` or `cd <index>` | Navigates into directories using relative, absolute (`/`), multi-segment paths, or numeric indexes. Use `..` to go back. |
| `mkdir` | `mkdir <key>` | Creates a new empty nested directory (dictionary) at the current level. **Always processes input as a literal name, ignoring index numbers.** |
| `find` | `find <query> [-k] [-v] [-s]` | Recursively searches the entire vault. Masks values by default unless `-s` (show) is specified; limits scope with `-k` (keys) or `-v` (values). |
| `get` | `get <key/id> [-r \| --reveal] [-c \| --copy]` | Displays a node. **Masked by default**; use `-r` to reveal in terminal, or `-c` to copy value to system clipboard (auto-clears after 30s if unchanged). Renders nested subtree if targeting a directory. |
| `info` | `info <key/id>` | Displays metadata for a node, including ISO timestamps (`created_at` and `updated_at`). |
| `stats` | `stats` | Displays statistics for the loaded vault, including total directory count, total key-value nodes, maximum tree depth, and estimated in-memory size. |
| `genpass` | `genpass [length] [--no-sym] [--no-num] [--set <key>]` | Generates a cryptographically strong password. Supports flags `-ns` (no symbols), `-nn` (no numbers), and `-s <key>` to directly persist into the active path. |
| `set` | `set <key/index> <value>` | Assigns a string value to a key or updates an existing node via its index number. Blocks overwriting directory nodes and prompts for confirmation if updating existing values. |
| `rename` | `rename <key/index> <new_key>` | Renames a key or directory at the current path. Enforces strict name validation (no `/` or spaces) and prevents key collisions. |
| `copy` | `copy <key/index>` | Copies a key or directory to the internal clipboard for safe deep duplication elsewhere. |
| `cut` | `cut <key/index>` | Stages a key or directory to the clipboard for moving. Prevents circular tree placement into child descendants. |
| `paste` | `paste [new_name]` | Pastes clipboard content into current directory. Accepts an optional new key name to prevent collisions or duplicate locally. |
| `rm` | `rm <exact_key>` | Detaches a key or an entire directory from active RAM state. **Enforces security confirmation and bypasses numeric index translation.** |
| `passwd` | `passwd <new_file>` | Migrates current vault data into a new encrypted file under a new master password, leaving original database untouched. |
| `export` | `export <key/id> <filename>` | Exports a specific node/subtree into an encrypted standalone `.crp` file with a dedicated passphrase. |
| `import` | `import <filename>` | Decrypts and imports an external encrypted `.crp` file into the current directory branch. |
| `save` | `save` | Derives key via Scrypt, rotates salt, re-encrypts RAM data with `CRP2` header, preserves a `.bak` backup, and atomically replaces the vault file via a validated temporary file. |
| `clear` | `clear` | Clears the screen to prevent optical leaking of sensitive terminal logs. |
| `exit` | `exit` | Terminates the session. If unsaved changes exist in RAM, prompts for explicit user confirmation before exiting. |

> ⚠️ **Exact Match Priority Rule:** If you pass an integer (e.g., `get 1`) to a command, the system will first look for a key literally named `"1"`. If no such literal key exists, it will fall back to resolving it as the 1st item from the last sorted `ls` output.

> 🔴 **CRITICAL EXCEPTIONS:** The `mkdir` and `rm` commands explicitly bypass index resolution. For example, `rm 1` will search exclusively for a key literally named `"1"` and will never map to the first item of an `ls` block.

---

## 💡 Example Session

```text
$ python main.py production_secrets

=== Secure Backup Manager ===
Enter Master Password: 
[-] Access Granted. Vault loaded into RAM.

[Vault:/]🔑 mkdir infrastructure
[-] Created directory 'infrastructure'. You can now 'cd' into it.

[Vault:/]🔑 cd 1

[Vault:/infrastructure]🔑 set prod_db_host 10.0.0.5
[-] Successfully set 'prod_db_host'. Remember to 'save'.

[Vault:/infrastructure]🔑 set secondary_db 10.0.0.6
[-] Successfully set 'secondary_db'. Remember to 'save'.

[Vault:/infrastructure]🔑 ls

Available Keys:
  1. [VAL] prod_db_host
  2. [VAL] secondary_db

[Vault:/infrastructure]🔑 get 1
prod_db_host: ********

[Vault:/infrastructure]🔑 get 1 -r -c
prod_db_host: 10.0.0.5
[-] Value for 'prod_db_host' copied to system clipboard.

[Vault:/infrastructure]🔑 info 1

Metadata for 'prod_db_host':
  Created At: 2026-11-03T03:15:20.104128
  Updated At: 2026-11-03T03:15:20.104128

[Vault:/infrastructure]🔑 copy 1
[-] Copied 'prod_db_host' to clipboard.

[Vault:/infrastructure]🔑 paste backup_db_host
[+] Successfully copied 'prod_db_host' to 'backup_db_host'. Remember to 'save'.

[Vault:/infrastructure]🔑 cd ..

[Vault:/]🔑 ls --tree -m

./
└── infrastructure/
    ├── backup_db_host: ********
    ├── prod_db_host: ********
    └── secondary_db: ********

[Vault:/]🔑 find host

Search Results for 'host' (2 found):
  1. [VAL] /infrastructure/backup_db_host -> ******** (Matched: KEY)
  2. [VAL] /infrastructure/prod_db_host -> ******** (Matched: KEY)

[Vault:/]🔑 cd /infrastructure

[Vault:/infrastructure]🔑 genpass 16 -s api_token

Generated Password: kP9#mX2$vL8*wZ5!
[-] Successfully set 'api_token'. Remember to 'save'.

[Vault:/infrastructure]🔑 stats

=== Vault Statistics ===
  Total Directories: 1
  Total Keys/Values: 3
  Maximum Tree Depth: 1
  Estimated DB Size: 418 B

[Vault:/infrastructure]🔑 export prod_db_host db_host_backup.crp
=== Encrypting Exported File ===
Enter password for the export file: 
[+] Successfully exported 'prod_db_host' to 'db_host_backup.crp'.

[Vault:/infrastructure]🔑 save
[+] Database encrypted and safely written to disk.

[Vault:/infrastructure]🔑 exit
Exiting.
```

---

## 💾 Persistence, Backups & Clipboard Behavior

* **Atomic `save` & Validation:** Saving writes the encrypted `CRP2` payload to a temporary file in the same directory, flushes and calls `os.fsync()`, and validates decryption and JSON structure before atomically replacing the target vault via `os.replace`. On success, it also updates `<vault>.manifest.json` alongside the vault and `~/.cryptovault/state.json` for version/rollback tracking.
* **Automatic `.bak` Backups:** Whenever `save` overwrites an existing `.crp` file (including during automatic V1-to-V2 migration), the previous vault file is preserved as `<vault>.crp.bak` before replacement.
* **Clipboard Auto-Clear (`get -c`):** Copying a secret with `get -c` schedules a 30-second background timer (`clipboard_clear_seconds = 30`) that clears the system clipboard only if its contents still match the copied secret. Note that OS clipboard history (such as Windows Clipboard History) or cloud clipboard sync may still retain copied secrets after auto-clear.

---

## 🔄 Safe Local Git & Google Drive Workflow

If you store or synchronize your encrypted vault using local Git or Google Drive, follow these practices:

* **Single-Writer Model:** Edit and save the vault from one device at a time and wait for cloud sync to finish before opening it elsewhere. `<vault>.manifest.json` and `~/.cryptovault/state.json` provide rollback and version-conflict detection as a safety net—not a merge tool for concurrent edits.
* **Git Hygiene & `.gitignore`:** Never commit plaintext exports, unencrypted files, or `.bak` backups to Git. By default, `.gitignore` excludes `*.crp`, `*.manifest.json`, and `*.bak`. If you choose to track an encrypted `.crp` file in a private local repository, keep it strictly encrypted and remember that local Git history retains all past `.crp` snapshots.
* **Independent Offline Backups & Account Security:** Protect your Google account with MFA or a Passkey, and maintain at least one independent offline backup outside Google Drive. Periodically archive and verify your local repository using Git bundles:
  ```bash
  git bundle create cryptovault-backup.bundle --all
  git bundle verify cryptovault-backup.bundle
  ```

---

## ⚠️ Important Security Disclaimers

1. **Offline Brute-Force Attacks:** The 5-attempt login lockout (`max_login_attempts = 5`) and exponential backoff apply only to interactive CLI sessions. An attacker with a copy of your `.crp` file can attempt offline password guesses without triggering CLI lockouts. While memory-hard `scrypt` slows down guessing, your primary defense against offline attacks is a strong, high-entropy Master Password.
2. **Memory Safety:** Plaintext structures are held in Python's memory heap during the active session. Ensure your host environment is fully secured against unauthorized local inspection, debugging, or memory dumping processes.
3. **Zero-Knowledge Recovery:** This architecture features a strict zero-knowledge model. There is no back-door, alternative recovery key, or bypass mechanism. If the master password is lost or forgotten, the underlying data payload cannot be recovered.
4. **Data Loss Mitigation (Friction Protocol):** Destructive functions (`rm`) utilize varying levels of structural confirmation:

* **Leaf/Empty Directories:** Require a literal `YES` confirmation.
* **Populated Sub-trees:** Require a recursive deep-purge validation string (`DELETE_ALL`) to deter unexpected downstream node termination.
