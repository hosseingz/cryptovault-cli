from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.hazmat.primitives import hashes
from cryptography.fernet import Fernet
from typing import Optional
import datetime
import getpass
import hashlib
import secrets
import tempfile
import threading
import shutil
import base64
import string
import json
import copy
import uuid
import sys
import time
import os


VAULT_META_KEY = "_vault_meta"


class RollbackDetectedError(Exception):
    """Raised when a loaded vault shows version rollback or split-brain conflict."""

    def __init__(
        self,
        message: str,
        reason: str = "rollback",
        vault_id: Optional[str] = None,
        loaded_version: int = 0,
        expected_version: int = 0,
        local_version: Optional[int] = None,
        manifest_version: Optional[int] = None,
        loaded_sha256: Optional[str] = None,
        expected_sha256: Optional[str] = None,
    ):
        super().__init__(message)
        self.reason = reason
        self.vault_id = vault_id
        self.loaded_version = loaded_version
        self.expected_version = expected_version
        self.local_version = local_version
        self.manifest_version = manifest_version
        self.loaded_sha256 = loaded_sha256
        self.expected_sha256 = expected_sha256


class SecureBackupManager:
    def __init__(self, filepath="passwords.crp", state_filepath=None):
        self.filepath = filepath
        default_state_path = os.path.expanduser("~/.cryptovault/state.json")
        self.state_filepath = (
            default_state_path
            if state_filepath is None
            else state_filepath
        )
        self._is_default_state_path = (
            state_filepath is None
            or os.path.abspath(self.state_filepath) == os.path.abspath(default_state_path)
        )
        self.data = {}  # Holds the unencrypted data strictly in RAM
        self.has_unsaved_changes = False

    MAGIC_HEADER = b"CRP2"

    @staticmethod
    def _parse_non_negative_int(value, default: int = 0) -> int:
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            return default
        return value

    @staticmethod
    def _parse_str(value) -> Optional[str]:
        if isinstance(value, str) and value.strip():
            return value
        return None

    def _manifest_path(self) -> str:
        return f"{self.filepath}.manifest.json"

    def _extract_vault_meta(self, data: dict) -> tuple:
        if not isinstance(data, dict):
            return None, 0
        meta = data.get(VAULT_META_KEY)
        if not isinstance(meta, dict):
            return None, 0
        vault_id = self._parse_str(meta.get("vault_id"))
        version = self._parse_non_negative_int(meta.get("version"), default=0)
        return vault_id, version

    def _atomic_write_json(self, filepath: str, payload_dict: dict) -> None:
        abs_path = os.path.abspath(filepath)
        target_dir = os.path.dirname(abs_path)
        os.makedirs(target_dir, exist_ok=True)
        target_name = os.path.basename(abs_path)
        tmp_path = None
        try:
            with tempfile.NamedTemporaryFile(
                mode='w',
                encoding='utf-8',
                dir=target_dir,
                prefix=f".{target_name}.",
                suffix=".tmp",
                delete=False,
            ) as tmp_file:
                tmp_path = tmp_file.name
                json.dump(payload_dict, tmp_file, indent=4)
                tmp_file.flush()
                os.fsync(tmp_file.fileno())
            os.replace(tmp_path, abs_path)
            tmp_path = None
        except Exception:
            if tmp_path and os.path.exists(tmp_path):
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass
            raise

    def _read_state(self) -> dict:
        if not self.state_filepath or not os.path.exists(self.state_filepath):
            return {}
        try:
            with open(self.state_filepath, 'r', encoding='utf-8') as f:
                state = json.load(f)
            return state if isinstance(state, dict) else {}
        except (OSError, json.JSONDecodeError, ValueError):
            return {}

    def _update_local_state(self, vault_id: str, version: int, sha256_hex: str, updated_at: str) -> None:
        state = self._read_state()
        state[vault_id] = {
            "last_version": version,
            "last_sha256": sha256_hex,
            "updated_at": updated_at,
        }
        try:
            self._atomic_write_json(self.state_filepath, state)
        except PermissionError:
            if not self._is_default_state_path:
                raise

    def _read_manifest(self) -> Optional[dict]:
        manifest_path = self._manifest_path()
        if not os.path.exists(manifest_path):
            return None
        try:
            with open(manifest_path, 'r', encoding='utf-8') as f:
                manifest = json.load(f)
            return manifest if isinstance(manifest, dict) else None
        except (OSError, json.JSONDecodeError, ValueError):
            return None

    def _derive_key_scrypt(self, password: str, salt: bytes) -> bytes:
        """
        Derives a Fernet key using scrypt (Memory-Hard KDF).
        n=131072 (2^17), r=8, p=1 requires ~128MB RAM per attempt to defeat GPU brute-force.
        """
        kdf = Scrypt(
            salt=salt,
            length=32,
            n=2**17,
            r=8,
            p=1,
        )
        return base64.urlsafe_b64encode(kdf.derive(password.encode('utf-8')))

    def _derive_key_pbkdf2(self, password: str, salt: bytes) -> bytes:
        """Derives a Fernet key using legacy PBKDF2HMAC for backward compatibility."""
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=600000,
        )
        return base64.urlsafe_b64encode(kdf.derive(password.encode('utf-8')))

    def load_file(self, password: str, allow_rollback: bool = False, track_state: bool = True) -> bool:
        """
        Reads the encrypted file, detects KDF format, and decrypts content into RAM.
        Supports both V2 (scrypt) and legacy V1 (PBKDF2) formats, as well as
        rollback and split-brain version conflict detection.
        """
        if not os.path.exists(self.filepath):
            self.data = {}
            self.has_unsaved_changes = False
            return True

        try:
            with open(self.filepath, 'rb') as file:
                payload = file.read()

            if len(payload) < 16:
                return False

            file_sha256 = hashlib.sha256(payload).hexdigest()
            is_v2 = payload.startswith(self.MAGIC_HEADER)

            # V2 Format: Starts with Magic Header "CRP2"
            if is_v2:
                if len(payload) < 20:  # 4 bytes magic + 16 bytes salt
                    return False
                salt = payload[4:20]
                ciphertext = payload[20:]
                key = self._derive_key_scrypt(password, salt)
            else:
                # Legacy V1 Format: Direct [16 bytes Salt][Ciphertext]
                salt = payload[:16]
                ciphertext = payload[16:]
                key = self._derive_key_pbkdf2(password, salt)

            fernet = Fernet(key)
            decrypted_bytes = fernet.decrypt(ciphertext)
            loaded_data = json.loads(decrypted_bytes.decode('utf-8'))
            if not isinstance(loaded_data, dict):
                return False
        except Exception:
            return False

        if track_state:
            vault_id, loaded_version = self._extract_vault_meta(loaded_data)

            local_entry = None
            local_last_version = 0
            local_last_sha256 = None
            if vault_id is not None:
                state = self._read_state()
                raw_entry = state.get(vault_id)
                if isinstance(raw_entry, dict):
                    local_entry = raw_entry
                    local_last_version = self._parse_non_negative_int(raw_entry.get("last_version"), default=0)
                    local_last_sha256 = self._parse_str(raw_entry.get("last_sha256"))

            manifest = self._read_manifest()
            manifest_vault_id = None
            manifest_version = 0
            manifest_sha256 = None
            if manifest is not None:
                manifest_vault_id = self._parse_str(manifest.get("vault_id"))
                manifest_version = self._parse_non_negative_int(manifest.get("version"), default=0)
                manifest_sha256 = self._parse_str(manifest.get("vault_sha256"))

            local_version_recorded = local_last_version if local_entry is not None else None
            manifest_version_recorded = manifest_version if manifest is not None else None
            expected_version = max(loaded_version, local_last_version, manifest_version)

            conflict_reason = None
            conflict_msg = None
            expected_sha256 = None

            if (
                manifest is not None
                and vault_id is not None
                and manifest_vault_id is not None
                and vault_id != manifest_vault_id
            ):
                conflict_reason = "vault_id_mismatch"
                expected_sha256 = manifest_sha256 or local_last_sha256
                conflict_msg = (
                    f"Vault ID mismatch: loaded vault_id '{vault_id}' (v{loaded_version}) "
                    f"does not match sidecar manifest vault_id '{manifest_vault_id}' (v{manifest_version})."
                )
            elif loaded_version < local_last_version or loaded_version < manifest_version:
                conflict_reason = "rollback"
                if manifest_version >= local_last_version and manifest_sha256:
                    expected_sha256 = manifest_sha256
                else:
                    expected_sha256 = local_last_sha256
                conflict_msg = (
                    f"Rollback detected: loaded vault version {loaded_version} is older than "
                    f"expected version {expected_version} "
                    f"(local={local_version_recorded}, manifest={manifest_version_recorded})."
                )
            elif loaded_version > 0 and (
                (
                    local_last_version > 0
                    and loaded_version == local_last_version
                    and local_last_sha256
                    and file_sha256 != local_last_sha256
                )
                or (
                    manifest_version > 0
                    and loaded_version == manifest_version
                    and manifest_sha256
                    and file_sha256 != manifest_sha256
                )
            ):
                conflict_reason = "split_brain"
                if (
                    local_last_version > 0
                    and loaded_version == local_last_version
                    and local_last_sha256
                    and file_sha256 != local_last_sha256
                ):
                    expected_sha256 = local_last_sha256
                else:
                    expected_sha256 = manifest_sha256
                conflict_msg = (
                    f"Split-brain conflict detected at version {loaded_version}: "
                    f"loaded vault SHA-256 ({file_sha256[:12]}...) differs from "
                    f"expected SHA-256 ({(expected_sha256 or '')[:12]}...)."
                )

            if conflict_reason is not None and not allow_rollback:
                self.data = {}
                self.has_unsaved_changes = False
                raise RollbackDetectedError(
                    conflict_msg,
                    reason=conflict_reason,
                    vault_id=vault_id,
                    loaded_version=loaded_version,
                    expected_version=expected_version,
                    local_version=local_version_recorded,
                    manifest_version=manifest_version_recorded,
                    loaded_sha256=file_sha256,
                    expected_sha256=expected_sha256,
                )

            if vault_id is not None and loaded_version >= local_last_version:
                if (
                    local_entry is None
                    or local_last_version != loaded_version
                    or local_last_sha256 != file_sha256
                ):
                    now_utc = datetime.datetime.now(datetime.timezone.utc).isoformat()
                    self._update_local_state(vault_id, loaded_version, file_sha256, now_utc)

        self.data = loaded_data
        self.has_unsaved_changes = False

        if not is_v2:
            print("\n[i] Notice: Vault opened using legacy PBKDF2 format.")
            print("    Execute 'save' to upgrade this vault to memory-hard Scrypt (128MB RAM protection).")

        return True

    def _validate_v2_file(self, filepath: str, password: str) -> None:
        """
        Reads back a written V2 vault file and verifies the CRP2 header,
        salt, Fernet decryption with the given password, and JSON structure.
        """
        with open(filepath, 'rb') as file:
            payload = file.read()

        if len(payload) < 20 or not payload.startswith(self.MAGIC_HEADER):
            raise ValueError("Vault validation failed: invalid CRP2 header.")

        salt = payload[4:20]
        ciphertext = payload[20:]
        key = self._derive_key_scrypt(password, salt)
        decrypted_bytes = Fernet(key).decrypt(ciphertext)
        json.loads(decrypted_bytes.decode('utf-8'))

    def save_file(self, password: str, create_backup: bool = True, track_state: bool = True):
        """
        Encrypts the in-memory database using scrypt (Memory-Hard) with fresh salt rotation,
        writes atomically via a validated same-directory temp file, and optionally preserves
        the previous vault as a .bak file before replacing.
        """
        tmp_path = None
        had_prev_meta = VAULT_META_KEY in self.data
        prev_meta = copy.deepcopy(self.data[VAULT_META_KEY]) if had_prev_meta else None
        vault_replaced = False
        vault_id = None
        new_version = 0
        updated_at = None

        try:
            if track_state:
                vault_id, current_version = self._extract_vault_meta(self.data)
                if not vault_id:
                    vault_id = str(uuid.uuid4())
                state = self._read_state()
                local_entry = state.get(vault_id)
                local_last_version = (
                    self._parse_non_negative_int(local_entry.get("last_version"), default=0)
                    if isinstance(local_entry, dict)
                    else 0
                )
                new_version = max(current_version, local_last_version) + 1
                updated_at = datetime.datetime.now(datetime.timezone.utc).isoformat()
                self.data[VAULT_META_KEY] = {
                    "vault_id": vault_id,
                    "version": new_version,
                    "updated_at": updated_at,
                }

            json_bytes = json.dumps(self.data, indent=4).encode('utf-8')
            salt = os.urandom(16)
            key = self._derive_key_scrypt(password, salt)
            fernet = Fernet(key)
            ciphertext = fernet.encrypt(json_bytes)

            # Structure: [4 bytes Magic "CRP2"][16 bytes Salt][Fernet Ciphertext]
            payload = self.MAGIC_HEADER + salt + ciphertext

            target_dir = os.path.dirname(os.path.abspath(self.filepath))
            target_name = os.path.basename(self.filepath)
            with tempfile.NamedTemporaryFile(
                mode='wb',
                dir=target_dir,
                prefix=f".{target_name}.",
                suffix=".tmp",
                delete=False,
            ) as tmp_file:
                tmp_path = tmp_file.name
                tmp_file.write(payload)
                tmp_file.flush()
                os.fsync(tmp_file.fileno())

            self._validate_v2_file(tmp_path, password)

            if create_backup and os.path.exists(self.filepath):
                shutil.copy2(self.filepath, self.filepath + ".bak")

            os.replace(tmp_path, self.filepath)
            tmp_path = None
            vault_replaced = True
            self.has_unsaved_changes = False

            if track_state:
                vault_sha256 = hashlib.sha256(payload).hexdigest()
                manifest_data = {
                    "vault_id": vault_id,
                    "version": new_version,
                    "vault_sha256": vault_sha256,
                    "updated_at": updated_at,
                }
                self._atomic_write_json(self._manifest_path(), manifest_data)
                self._update_local_state(vault_id, new_version, vault_sha256, updated_at)
        except Exception:
            if not vault_replaced:
                if track_state:
                    if had_prev_meta:
                        self.data[VAULT_META_KEY] = prev_meta
                    else:
                        self.data.pop(VAULT_META_KEY, None)
                self.has_unsaved_changes = True
            if tmp_path and os.path.exists(tmp_path):
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass
            raise

    def set_value(self, keys: list, value):
        """
        Sets a value inside a nested dictionary dynamically using a list of keys.
        Values are wrapped in a metadata dictionary containing the actual value and timestamps.
        """
        if not keys or keys[0] == VAULT_META_KEY:
            return
        current = self.data
        for key in keys[:-1]:
            if key not in current or not isinstance(current[key], dict):
                current[key] = {}
            current = current[key]
            
        now = datetime.datetime.now().isoformat()
        
        # If updating an existing key, preserve created_at
        if keys[-1] in current and isinstance(current[keys[-1]], dict) and "_meta" in current[keys[-1]]:
            created_at = current[keys[-1]]["_meta"].get("created_at", now)
            current[keys[-1]] = {
                "_meta": {
                    "created_at": created_at,
                    "updated_at": now
                },
                "value": value
            }
        else:
            current[keys[-1]] = {
                "_meta": {
                    "created_at": now,
                    "updated_at": now
                },
                "value": value
            }
            
        self.has_unsaved_changes = True

    def create_directory(self, keys: list):
        """
        Creates a new empty directory (dictionary) at the specified path.
        Does not wrap the dictionary in metadata.
        """
        if not keys or keys[0] == VAULT_META_KEY:
            return
        current = self.data
        for key in keys[:-1]:
            if key not in current or not isinstance(current[key], dict) or self._is_wrapped_value(current[key]):
                current[key] = {}
            current = current[key]
            
        current[keys[-1]] = {}
        self.has_unsaved_changes = True

    def _is_wrapped_value(self, node):
        """Helper to check if a dictionary node is a wrapped metadata value."""
        return isinstance(node, dict) and "_meta" in node and "value" in node

    def get_value(self, keys: list, raw=False):
        """
        Retrieves a value from a nested dictionary path.
        If raw=False, unwraps the value from its metadata container for seamless CLI interaction.
        Returns None if the path or key does not exist.
        """
        if keys and keys[0] == VAULT_META_KEY:
            return None
        current = self.data
        for key in keys:
            if isinstance(current, dict) and key in current:
                current = current[key]
            else:
                return None
                
        if not raw and self._is_wrapped_value(current):
            return current["value"]
            
        return current

    def remove_value(self, keys: list) -> bool:
        """
        Removes a target key or sub-tree dynamically using its precise path list.
        Returns True if deleted successfully, False if path resolution fails.
        """
        if not keys or keys[0] == VAULT_META_KEY:
            return False
            
        current = self.data
        for key in keys[:-1]:
            if isinstance(current, dict) and key in current:
                current = current[key]
            else:
                return False
                
        if isinstance(current, dict) and keys[-1] in current:
            del current[keys[-1]]
            self.has_unsaved_changes = True
            return True
        return False

    def rename_value(self, path: list, old_key: str, new_key: str) -> bool:
        """
        Renames an existing key inside a nested dictionary path.
        Returns True if successful, False if the path resolution fails or key collision occurs.
        """
        if (path and path[0] == VAULT_META_KEY) or (
            not path and (old_key == VAULT_META_KEY or new_key == VAULT_META_KEY)
        ):
            return False
        current = self.data
        for key in path:
            if isinstance(current, dict) and key in current:
                current = current[key]
            else:
                return False

        if isinstance(current, dict) and old_key in current and new_key not in current:
            current[new_key] = current.pop(old_key)
            self.has_unsaved_changes = True
            return True
        return False

    def search(self, query: str, search_keys: bool = True, search_values: bool = True) -> list:
        """
        Recursively searches the entire data tree for matching keys or values.
        Returns a list of dicts containing path, node type, match location, and value.
        """
        results = []
        target = query.lower()

        def _traverse(node: dict, current_path: list):
            for key, val in node.items():
                path = current_path + [key]
                is_dir = isinstance(val, dict)
                key_matched = search_keys and (target in key.lower())

                if key in ("_meta", VAULT_META_KEY):
                    continue
                    
                is_val_node = self._is_wrapped_value(val)
                
                if is_dir and not is_val_node:
                    if key_matched:
                        results.append({
                            "path": path,
                            "type": "DIR",
                            "match_in": "KEY",
                            "value": None
                        })
                    _traverse(val, path)
                else:
                    actual_val = val["value"] if is_val_node else val
                    val_str = str(actual_val)
                    val_matched = search_values and (target in val_str.lower())
                    if key_matched or val_matched:
                        match_in = "BOTH" if (key_matched and val_matched) else ("KEY" if key_matched else "VAL")
                        results.append({
                            "path": path,
                            "type": "VAL",
                            "match_in": match_in,
                            "value": val_str
                        })

        _traverse(self.data, [])
        return results

    def get_all_data(self) -> dict:
        """Returns the entire dictionary currently held in RAM."""
        return self.data
        
    def get_stats(self) -> dict:
        """Calculates and returns statistics about the vault structure."""
        stats = {
            "total_dirs": 0,
            "total_keys": 0,
            "max_depth": 0,
            "estimated_size_bytes": len(json.dumps(self.data).encode('utf-8'))
        }

        def _traverse(node, current_depth):
            stats["max_depth"] = max(stats["max_depth"], current_depth)
            for key, val in node.items():
                if key in ("_meta", VAULT_META_KEY):
                    continue
                if isinstance(val, dict) and not self._is_wrapped_value(val):
                    stats["total_dirs"] += 1
                    _traverse(val, current_depth + 1)
                else:
                    stats["total_keys"] += 1

        _traverse(self.data, 0)
        return stats

    def export_branch(self, keys: list, password: str, export_filepath: str) -> bool:
        """
        Exports a specific subtree to a securely encrypted standalone file.
        Uses the same Scrypt+Fernet architecture for secure transit.
        """
        if keys and keys[0] == VAULT_META_KEY:
            return False

        node_to_export = self.get_value(keys, raw=True)
        if node_to_export is None:
            return False

        # Create a temporary manager to handle encryption exactly like main file
        temp_manager = SecureBackupManager(export_filepath, state_filepath=self.state_filepath)
        # Deep copy ensures we don't accidentally mutate the active RAM state
        exported_data = copy.deepcopy(node_to_export)
        if isinstance(exported_data, dict):
            exported_data.pop(VAULT_META_KEY, None)
        temp_manager.data = exported_data
        try:
            temp_manager.save_file(password, create_backup=False, track_state=False)
            return True
        except Exception:
            return False

    def import_branch(self, import_filepath: str, password: str, destination_keys: list) -> bool:
        """
        Imports an encrypted standalone file into a specific node within the active RAM tree.
        """
        if destination_keys and destination_keys[0] == VAULT_META_KEY:
            return False

        temp_manager = SecureBackupManager(import_filepath, state_filepath=self.state_filepath)
        if not temp_manager.load_file(password, allow_rollback=True, track_state=False):
            return False

        imported_data = copy.deepcopy(temp_manager.data)
        if isinstance(imported_data, dict):
            imported_data.pop(VAULT_META_KEY, None)

        # Fetch the destination parent
        current = self.data
        if destination_keys:
            for key in destination_keys[:-1]:
                if key not in current or not isinstance(current[key], dict):
                    current[key] = {}
                current = current[key]

            target_key = destination_keys[-1]
            if target_key in current and isinstance(current[target_key], dict) and not self._is_wrapped_value(current[target_key]):
                current[target_key].update(imported_data)
            else:
                current[target_key] = imported_data
        else:
            # Import to root
            self.data.update(imported_data)

        self.has_unsaved_changes = True
        return True

class SecureBackupCLI:
    def __init__(self, manager: SecureBackupManager):
        self.manager = manager
        self.current_path = []  # Tracks the current position in the nested dict
        self.master_password = ""
        self.clipboard = None  # Stores metadata: {'op': 'COPY'|'CUT', 'path': list, 'key': str}
        self.max_login_attempts = 5
        self.clipboard_clear_seconds = 30
        self._clipboard_timer = None

    def _cancel_clipboard_timer(self):
        """Cancels any pending clipboard auto-clear timer."""
        if self._clipboard_timer is not None:
            self._clipboard_timer.cancel()
            self._clipboard_timer = None

    def _schedule_clipboard_clear(self, secret_value: str):
        """Schedules a daemon timer to clear the clipboard if it still matches secret_value."""
        self._cancel_clipboard_timer()

        def _clear_if_unchanged():
            try:
                import pyperclip
                if pyperclip.paste() == secret_value:
                    pyperclip.copy("")
            except Exception:
                pass
            finally:
                if self._clipboard_timer is timer:
                    self._clipboard_timer = None

        timer = threading.Timer(self.clipboard_clear_seconds, _clear_if_unchanged)
        timer.daemon = True
        self._clipboard_timer = timer
        timer.start()
 

    def _clear_screen(self):
        """Clears the terminal screen for security."""
        os.system('cls' if os.name == 'nt' else 'clear')

    def _get_current_node(self):
        """Returns the dictionary node at the current path."""
        if not self.current_path:
            return self.manager.get_all_data()
        return self.manager.get_value(self.current_path)

    def _print_prompt(self):
        """Generates a dynamic prompt based on the current path."""
        path_str = "/" + "/".join(self.current_path)
        print(f"\n[Vault:{path_str}]🔑 ", end="")

    def _is_reserved_root_key(self, key: str, node: dict = None) -> bool:
        """Checks whether key targets the reserved internal _vault_meta at vault root."""
        if key != VAULT_META_KEY:
            return False
        if node is not None:
            return node is self.manager.get_all_data()
        return not self.current_path

    def _print_tree(self, node: dict, prefix: str = "", mask_values: bool = False):
        """
        Recursively renders nested dictionary structures as a formatted tree.
        """
        if not node:
            print(f"{prefix}└── (empty)")
            return

        # Sort items: nested directories first, then alphabetically, filtering internal metadata
        filtered_items = [
            (k, v)
            for k, v in sorted(
                node.items(),
                key=lambda item: (0 if isinstance(item[1], dict) else 1, item[0].lower()),
            )
            if k not in ("_meta", VAULT_META_KEY)
        ]

        if not filtered_items:
            print(f"{prefix}└── (empty)")
            return

        for index, (key, value) in enumerate(filtered_items):
            is_last = (index == len(filtered_items) - 1)
            connector = "└── " if is_last else "├── "

            if isinstance(value, dict) and "_meta" in value and "value" in value:
                display_val = "********" if mask_values else value["value"]
                print(f"{prefix}{connector}{key}: {display_val}")
            elif isinstance(value, dict):
                print(f"{prefix}{connector}{key}/")
                extension = "    " if is_last else "│   "
                self._print_tree(value, prefix + extension, mask_values)
            else:
                display_val = "********" if mask_values else value
                print(f"{prefix}{connector}{key}: {display_val}")

    def _get_sorted_keys(self, node: dict) -> list:
        """
        Sorts keys within a dictionary node. 
        Directories (nested dicts) come first, then sorted alphabetically.
        """
        return sorted(
            [k for k in node.keys() if k not in ("_meta", VAULT_META_KEY)],
            key=lambda k: (0 if isinstance(node[k], dict) and not self.manager._is_wrapped_value(node[k]) else 1, k.lower()),
        )

    def _resolve_key(self, target: str, node: dict = None) -> str:
        """
        Resolves a numeric index input back to its actual string key.
        Implements 'Exact Match Priority' to prevent dangerous overwrites if a key is named '1'.
        """
        if node is None:
            node = self._get_current_node()
        if not isinstance(node, dict):
            return target

        if self._is_reserved_root_key(target, node=node):
            return target

        # 1. Exact Match Priority: If the key literally exists, return it immediately.
        if target in node and target != "_meta":
            return target

        # 2. Index Resolution: If input is a number, map it to the sorted list.
        if target.isdigit():
            idx = int(target)
            sorted_keys = self._get_sorted_keys(node)
            # Ensure the provided index is within valid bounds (1-based index)
            if 1 <= idx <= len(sorted_keys):
                return sorted_keys[idx - 1]

        # 3. Fallback: Return raw target (will naturally fail later if invalid)
        return target
        
    def authenticate(self) -> bool:
        """
        Handles the initial login/decryption phase with Brute-Force protection.
        Implements constant-time floor, exponential backoff, and hard lockout.
        """
        print("=== Secure Backup Manager ===")
        
        failed_attempts = 0
        
        while failed_attempts < self.max_login_attempts:
            password = getpass.getpass("Enter Master Password: ")
            
            # Start timer for constant-time mitigation
            start_time = time.time()

            try:
                success = self.manager.load_file(password)
            except RollbackDetectedError as err:
                elapsed = time.time() - start_time
                if elapsed < 0.5:
                    time.sleep(0.5 - elapsed)

                print(f"\n[⚠️ ROLLBACK / CONFLICT DETECTED] {err}")
                print(
                    f"    Reason: {err.reason} | Vault ID: {err.vault_id or 'N/A'} | "
                    f"Loaded Version: {err.loaded_version} | Expected Version: {err.expected_version}"
                )
                if err.local_version is not None or err.manifest_version is not None:
                    local_ver_str = err.local_version if err.local_version is not None else "N/A"
                    manifest_ver_str = err.manifest_version if err.manifest_version is not None else "N/A"
                    print(
                        f"    Local State Version: {local_ver_str} | "
                        f"Manifest Version: {manifest_ver_str}"
                    )
                confirm = input("[?] Load this vault anyway? (y/N): ").strip().lower()
                if confirm in ("y", "yes"):
                    if self.manager.load_file(password, allow_rollback=True):
                        self.master_password = password
                        print("[-] Access Granted. Vault loaded into RAM.")
                        return True
                    print("[!] Failed to load vault.")
                    return False
                print("[-] Load aborted to protect against rollback/conflict.")
                return False

            # Ensure the operation took at least 0.5 seconds (Constant-time floor)
            elapsed = time.time() - start_time
            if elapsed < 0.5:
                time.sleep(0.5 - elapsed)
                
            if success:
                self.master_password = password
                print("[-] Access Granted. Vault loaded into RAM.")
                return True
            else:
                failed_attempts += 1
                if failed_attempts >= self.max_login_attempts:
                    print(f"[!] Maximum login attempts ({self.max_login_attempts}) exceeded. System locked.")
                    return False
                    
                # Exponential backoff (1s, 2s, 4s, 8s, ...)
                delay = 2 ** (failed_attempts - 1)
                print(f"[!] Access Denied. Wrong password or corrupted file.")
                print(f"[-] Cooling down for {delay} seconds before next attempt...")
                time.sleep(delay)
                
        return False

    def cmd_ls(self, tree_mode: bool = False, mask_values: bool = False):
        """Lists keys at the current level or renders the subtree if tree_mode is True."""
        node = self._get_current_node()
        if isinstance(node, dict):
            sorted_keys = self._get_sorted_keys(node)
            if not sorted_keys:
                print("  (empty directory)")
                return

            if tree_mode:
                root_label = self.current_path[-1] if self.current_path else "."
                print(f"\n{root_label}/")
                self._print_tree(node, mask_values=mask_values)
                return

            print("\nAvailable Keys:")
            display_idx = 1
            for key in sorted_keys:
                if key in ("_meta", VAULT_META_KEY):
                    continue
                val = node[key]
                # Determine type: it is a DIR ONLY if it is a dict AND NOT a wrapped value. Otherwise it's a VAL.
                if isinstance(val, dict) and not self.manager._is_wrapped_value(val):
                    type_indicator = "[DIR]"
                else:
                    type_indicator = "[VAL]"
                print(f"  {display_idx}. {type_indicator} {key}")
                display_idx += 1
        else:
            display_val = "********" if mask_values else node
            print(f"\nValue: {display_val}")

    def cmd_cd(self, target: str):
        """Navigates inside the nested structure using relative or absolute paths."""
        target = target.strip()
        if not target:
            return

        # Direct jump to root
        if target in ("/", "~"):
            self.current_path = []
            return

        # Determine starting point: root if absolute path, else a copy of current path
        if target.startswith("/"):
            temp_path = []
        else:
            temp_path = list(self.current_path)

        # Split path segments and filter out empty parts (e.g., from trailing or double slashes)
        segments = [seg for seg in target.split("/") if seg]

        for seg in segments:
            if seg == ".":
                continue
            elif seg == "..":
                if temp_path:
                    temp_path.pop()
                continue

            # Fetch the dictionary node corresponding to temp_path
            current_node = self.manager.get_value(temp_path) if temp_path else self.manager.get_all_data()
            if not isinstance(current_node, dict):
                print(f"[!] Path resolution failed: '/{'/'.join(temp_path)}' is not a directory.")
                return

            # Resolve key name or numeric index relative to the current intermediate node
            resolved_seg = self._resolve_key(seg, node=current_node)

            if self._is_reserved_root_key(resolved_seg, node=current_node):
                loc = "/" + "/".join(temp_path)
                print(f"[!] Key or Index '{seg}' not found in '{loc}'.")
                return

            if resolved_seg in current_node:
                if isinstance(current_node[resolved_seg], dict) and not self.manager._is_wrapped_value(current_node[resolved_seg]):
                    temp_path.append(resolved_seg)
                else:
                    print(f"[!] '{resolved_seg}' is a value, not a directory. Cannot cd into it.")
                    return
            else:
                loc = "/" + "/".join(temp_path)
                print(f"[!] Key or Index '{seg}' not found in '{loc}'.")
                return

        # Commit the new path only if all segments resolved successfully
        self.current_path = temp_path
    
    def cmd_mkdir(self, key: str):
        """Creates a new empty dictionary (directory) at the current path."""
        node = self._get_current_node()
        if not isinstance(node, dict):
            print("[!] Cannot create a directory inside a value node.")
            return

        if self._is_reserved_root_key(key, node=node):
            print("[!] '_vault_meta' is reserved for internal vault metadata.")
            return

        # We DO NOT use _resolve_key here. 
        # If the user types 'mkdir 1', they explicitly want a directory named '1'.
        if key in node:
            print(f"[!] Key '{key}' already exists.")
            return

        # Use the manager's create_directory to safely implant an empty directory without metadata wrapping
        full_path = self.current_path + [key]
        self.manager.create_directory(full_path)
        print(f"[-] Created directory '{key}'. You can now 'cd' into it.")

    def cmd_get(self, key: str, reveal: bool = False, copy_to_clipboard: bool = False):
        """Retrieves and displays a value or renders a directory subtree. Values are masked by default unless reveal is True."""
        target_key = self._resolve_key(key)

        node = self._get_current_node()
        if self._is_reserved_root_key(target_key, node=node):
            print(f"[!] Key or Index '{key}' not found here.")
            return

        if isinstance(node, dict) and target_key in node:
            target_value = node[target_key]
            
            if isinstance(target_value, dict) and not self.manager._is_wrapped_value(target_value):
                print(f"\n{target_key}/")
                self._print_tree(target_value, mask_values=not reveal)
            else:
                actual_val = target_value["value"] if self.manager._is_wrapped_value(target_value) else target_value
                display_val = actual_val if reveal else "********"
                print(f"\n{target_key}: {display_val}")
                
                if copy_to_clipboard:
                    try:
                        import pyperclip
                        secret_str = str(actual_val)
                        pyperclip.copy(secret_str)
                        print(f"[-] Value for '{target_key}' copied to system clipboard. It will auto-clear in {self.clipboard_clear_seconds}s.")
                        print("[!] Warning: OS clipboard history (e.g., Windows Clipboard History) or cloud clipboard sync may retain the secret even after auto-clear.")
                        self._schedule_clipboard_clear(secret_str)
                    except ImportError:
                        print("[!] 'pyperclip' module is not installed. Run 'pip install pyperclip' to enable system clipboard copying.")
                    except Exception as e:
                        print(f"[!] Failed to copy to clipboard: {e}")
        else:
            print(f"[!] Key or Index '{key}' not found here.")

    def cmd_set(self, key: str, value: str):
        """Sets or updates a key-value pair at the current path."""
        node = self._get_current_node()
        if not isinstance(node, dict):
            print("[!] Cannot set a key-value pair inside a value node.")
            return

        target_key = self._resolve_key(key)

        if self._is_reserved_root_key(target_key, node=node):
            print("[!] '_vault_meta' is reserved for internal vault metadata.")
            return

        if target_key in node:
            if isinstance(node[target_key], dict) and not self.manager._is_wrapped_value(node[target_key]):
                print(f"[!] Target '{target_key}' is a directory. Cannot overwrite a directory with a value.")
                return

            confirm = input(f"[?] Key '{target_key}' already exists. Overwrite? (y/N): ").strip().lower()
            if confirm not in ("y", "yes"):
                print("[-] Update cancelled.")
                return

        full_path = self.current_path + [target_key]
        self.manager.set_value(full_path, value)
        print(f"[-] Successfully set '{target_key}'. Remember to 'save'.")

    def cmd_rename(self, old_target: str, new_key: str):
        """Renames a key or directory at the current path level."""
        node = self._get_current_node()
        if not isinstance(node, dict):
            print("[!] Cannot rename inside a value node.")
            return

        old_key = self._resolve_key(old_target)
        if self._is_reserved_root_key(old_key, node=node) or old_key not in node:
            print(f"[!] Key or Index '{old_target}' not found here.")
            return

        new_key = new_key.strip()
        if not new_key:
            print("[!] New key name cannot be empty.")
            return

        if self._is_reserved_root_key(new_key, node=node):
            print("[!] '_vault_meta' is reserved for internal vault metadata.")
            return

        if "/" in new_key:
            print("[!] Invalid name: Key names cannot contain '/'.")
            return

        if " " in new_key:
            print("[!] Invalid name: Key names cannot contain spaces.")
            return

        if new_key == old_key:
            print(f"[!] New key name is identical to the current key name.")
            return

        if new_key in node:
            conflict_type = "directory" if isinstance(node[new_key], dict) and not self.manager._is_wrapped_value(node[new_key]) else "value"
            print(f"[!] Key '{new_key}' already exists as a {conflict_type}. Rename aborted.")
            return

        if self.manager.rename_value(self.current_path, old_key, new_key):
            print(f"[-] Successfully renamed '{old_key}' to '{new_key}'. Remember to 'save'.")
        else:
            print("[!] Critical Failure: Failed to rename target key.")

    def cmd_copy(self, target: str):
        """Places a target key or directory into the clipboard for copying."""
        node = self._get_current_node()
        if not isinstance(node, dict):
            print("[!] Cannot copy from a value node.")
            return

        target_key = self._resolve_key(target)
        if self._is_reserved_root_key(target_key, node=node) or target_key not in node:
            print(f"[!] Key or Index '{target}' not found here.")
            return

        self.clipboard = {
            "op": "COPY",
            "path": list(self.current_path),
            "key": target_key,
        }
        print(f"[-] Copied '{target_key}' to clipboard.")

    def cmd_cut(self, target: str):
        """Places a target key or directory into the clipboard for moving."""
        node = self._get_current_node()
        if not isinstance(node, dict):
            print("[!] Cannot cut from a value node.")
            return

        target_key = self._resolve_key(target)
        if self._is_reserved_root_key(target_key, node=node) or target_key not in node:
            print(f"[!] Key or Index '{target}' not found here.")
            return

        self.clipboard = {
            "op": "CUT",
            "path": list(self.current_path),
            "key": target_key,
        }
        print(f"[-] Cut '{target_key}' to clipboard.")

    def cmd_paste(self, new_name: str = None):
        """Pastes the clipboard contents into the current directory."""
        if not self.clipboard:
            print("[!] Clipboard is empty. Use 'copy' or 'cut' first.")
            return

        dest_node = self._get_current_node()
        if not isinstance(dest_node, dict):
            print("[!] Cannot paste inside a value node.")
            return

        src_path = self.clipboard["path"]
        src_key = self.clipboard["key"]
        op = self.clipboard["op"]

        # Validate that the source still exists in the database
        src_parent = self.manager.get_value(src_path) if src_path else self.manager.get_all_data()
        if not isinstance(src_parent, dict) or src_key not in src_parent:
            print("[!] Source item no longer exists. Clipboard cleared.")
            self.clipboard = None
            return

        src_full_path = src_path + [src_key]

        # Prevent circular tree structures when moving a directory into its own subtree
        if op == "CUT" and self.current_path[:len(src_full_path)] == src_full_path:
            print("[!] Cannot move a directory into itself or one of its descendants.")
            return

        # Determine destination key name
        dest_key = new_name.strip() if new_name else src_key

        if self._is_reserved_root_key(dest_key, node=dest_node):
            print("[!] '_vault_meta' is reserved for internal vault metadata.")
            return

        if new_name:
            if not dest_key:
                print("[!] New key name cannot be empty.")
                return
            if "/" in dest_key:
                print("[!] Invalid name: Key names cannot contain '/'.")
                return
            if " " in dest_key:
                print("[!] Invalid name: Key names cannot contain spaces.")
                return

        # Handle same-location no-op for cut operations
        if op == "CUT" and src_path == self.current_path and src_key == dest_key:
            print("[-] Source and destination are identical. Nothing moved.")
            self.clipboard = None
            return

        # Handle key collisions in the destination directory
        if dest_key in dest_node:
            if isinstance(dest_node[dest_key], dict) and not self.manager._is_wrapped_value(dest_node[dest_key]):
                print(f"[!] Target '{dest_key}' already exists as a directory. Use 'paste <new_name>' to avoid collision.")
                return

            confirm = input(f"[?] Key '{dest_key}' already exists. Overwrite? (y/N): ").strip().lower()
            if confirm not in ("y", "yes"):
                print("[-] Paste cancelled.")
                return

        # Deep copy to ensure complete structural independence
        payload = copy.deepcopy(src_parent[src_key])

        # Preserve wrapped value nodes and directories without double-wrapping
        if self.manager._is_wrapped_value(payload):
            if isinstance(payload.get("_meta"), dict):
                payload["_meta"]["updated_at"] = datetime.datetime.now().isoformat()
            dest_node[dest_key] = payload
            self.manager.has_unsaved_changes = True
        elif isinstance(payload, dict):
            dest_node[dest_key] = payload
            self.manager.has_unsaved_changes = True
        else:
            dest_full_path = self.current_path + [dest_key]
            self.manager.set_value(dest_full_path, payload)

        if op == "CUT":
            self.manager.remove_value(src_full_path)
            self.clipboard = None
            print(f"[+] Successfully moved '{src_key}' to '{dest_key}'. Remember to 'save'.")
        else:
            print(f"[+] Successfully copied '{src_key}' to '{dest_key}'. Remember to 'save'.")

    def cmd_rm(self, target_key: str):
        """
        Removes a key or an entire directory from the current node level.
        Requires literal matches only (forbids index numeric mapping) and enforces target-aware confirmation terms.
        """
        node = self._get_current_node()
        if not isinstance(node, dict):
            print("[!] Cannot execute destruction commands on a leaf value node.")
            return

        # Explicit Security Friction: Strictly bypass index resolution. 
        # Even if target_key is a valid integer string, treat it strictly as a literal key name.
        if self._is_reserved_root_key(target_key, node=node) or target_key not in node:
            print(f"[!] Key '{target_key}' not found. Note: 'rm' strictly requires literal key names, not numeric IDs.")
            return

        target_node = node[target_key]
        
        # Scenario A: Non-empty Directory (Demands Recursive Deep-Purge Agreement)
        if isinstance(target_node, dict) and not self.manager._is_wrapped_value(target_node) and len(target_node) > 0:
            item_count = len(target_node)
            print(f"[⚠️ WARNING] '{target_key}' is a non-empty directory containing {item_count} active item(s).")
            print("[!] This action will recursively delete ALL nested keys inside this tree structure.")
            confirm = input("--> To proceed, type 'DELETE_ALL' exactly: ").strip()
            if confirm != "DELETE_ALL":
                print("[-] Aborted. No structures were harmed.")
                return

        # Scenario B: Leaf Node (Value) or Empty Directory (Requires Simple Affirmation)
        else:
            node_type = "empty directory" if isinstance(target_node, dict) and not self.manager._is_wrapped_value(target_node) else "value node"
            print(f"[⚠️ WARNING] You are about to delete the {node_type} named '{target_key}'.")
            confirm = input("--> To proceed, type 'YES' exactly: ").strip()
            if confirm != "YES":
                print("[-] Aborted. Deletion cancelled.")
                return

        # Execute dynamic structural detachment via manager
        full_path = self.current_path + [target_key]
        if self.manager.remove_value(full_path):
            print(f"[+] Successfully purged '{target_key}' from active RAM state. Remember to 'save'.")
        else:
            print("[!] Critical Failure: Failed to remove node structure from path state.")

    def cmd_passwd(self, new_filepath: str):
        """
        Exports the current database state into a new encrypted file under a new master password.
        Leaves the existing database file untouched.
        """
        new_filepath = new_filepath.strip()
        if not new_filepath.endswith(".crp"):
            new_filepath += ".crp"

        if os.path.exists(new_filepath):
            print(f"[!] Target file '{new_filepath}' already exists. Operation aborted to prevent overwrite.")
            return

        print("=== Master Password Migration ===")
        current_pwd = getpass.getpass("Enter CURRENT Master Password: ")
        if current_pwd != self.master_password:
            print("[!] Incorrect current password. Operation aborted.")
            return

        new_pwd = getpass.getpass("Enter NEW Master Password: ")
        if not new_pwd:
            print("[!] New password cannot be empty.")
            return

        confirm_pwd = getpass.getpass("Confirm NEW Master Password: ")
        if new_pwd != confirm_pwd:
            print("[!] Password confirmation mismatch. Operation aborted.")
            return

        try:
            # Instantiate an isolated manager pointing to the target file
            new_manager = SecureBackupManager(new_filepath, state_filepath=self.manager.state_filepath)
            new_manager.data = copy.deepcopy(self.manager.data)
            new_manager.data.pop(VAULT_META_KEY, None)
            new_manager.save_file(new_pwd)
            print(f"[+] Successfully migrated vault to new file: '{new_filepath}'.")
            print("[-] Existing database session remains active on the current file.")
        except Exception as e:
            print(f"[!] Critical Failure: Failed to write new database: {e}")

    def cmd_genpass(self, args: list):
        """
        Generates a cryptographically strong random password using the secrets module.
        Syntax: genpass [length] [--no-sym|-ns] [--no-num|-nn] [--set|-s <key>]
        """
        length = 8
        use_symbols = True
        use_numbers = True
        set_target_key = None

        # Parse arguments and flags
        idx = 0
        while idx < len(args):
            arg = args[idx]
            if arg in ("--no-sym", "-ns"):
                use_symbols = False
            elif arg in ("--no-num", "-nn"):
                use_numbers = False
            elif arg in ("--set", "-s"):
                if idx + 1 < len(args):
                    set_target_key = args[idx + 1]
                    idx += 1
                else:
                    print("[!] Usage error: '--set' requires a target key name.")
                    return
            elif arg.isdigit():
                length = int(arg)
            else:
                print(f"[!] Unknown option or invalid length: '{arg}'")
                print("[-] Usage: genpass [length] [--no-sym|-ns] [--no-num|-nn] [--set|-s <key>]")
                return
            idx += 1

        if length < 4:
            print("[!] Password length must be at least 4 characters.")
            return

        # Build character pools
        char_pools = [string.ascii_lowercase, string.ascii_uppercase]
        if use_numbers:
            char_pools.append(string.digits)
        if use_symbols:
            char_pools.append("!@#$%^&*()-_=+[]{}|;:,.<>?")

        # Guarantee at least one character from each active pool
        password_chars = [secrets.choice(pool) for pool in char_pools]

        # Fill the remainder from the aggregated universe
        full_universe = "".join(char_pools)
        for _ in range(length - len(password_chars)):
            password_chars.append(secrets.choice(full_universe))

        # Cryptographically shuffle to eliminate positional predictability
        secrets.SystemRandom().shuffle(password_chars)
        generated_password = "".join(password_chars)

        print(f"\nGenerated Password: {generated_password}")

        # Optionally persist directly into the active node structure
        if set_target_key:
            self.cmd_set(set_target_key, generated_password)

    def cmd_find(self, args: list):
        """
        Searches across the entire vault for matching keys and values.
        Syntax: find <query> [--keys|-k] [--vals|-v] [--show|-s]
        """
        if not args:
            print("[!] Usage: find <query> [--keys|-k] [--vals|-v] [--show|-s]")
            return

        query_parts = []
        only_keys = False
        only_vals = False
        show_values = False

        for arg in args:
            if arg in ("--keys", "-k"):
                only_keys = True
            elif arg in ("--vals", "-v"):
                only_vals = True
            elif arg in ("--show", "-s"):
                show_values = True
            elif arg.startswith("-"):
                print(f"[!] Unknown option: '{arg}'")
                print("[-] Usage: find <query> [--keys|-k] [--vals|-v] [--show|-s]")
                return
            else:
                query_parts.append(arg)

        query = " ".join(query_parts).strip()
        if not query:
            print("[!] Search query cannot be empty.")
            return

        # Determine search scope (if neither or both flags are set, search both)
        search_keys = True
        search_values = True
        if only_keys and not only_vals:
            search_values = False
        elif only_vals and not only_keys:
            search_keys = False

        results = self.manager.search(query, search_keys=search_keys, search_values=search_values)

        if not results:
            print(f"[-] No matches found for '{query}'.")
            return

        print(f"\nSearch Results for '{query}' ({len(results)} found):")
        for idx, item in enumerate(results, start=1):
            full_path_str = "/" + "/".join(item["path"])
            if item["type"] == "DIR":
                print(f"  {idx}. [DIR] {full_path_str}/")
            else:
                display_val = item["value"] if show_values else "********"
                print(f"  {idx}. [VAL] {full_path_str} -> {display_val} (Matched: {item['match_in']})")

    def cmd_info(self, key: str):
        """Displays metadata (creation and modification dates) for a specific key."""
        target_key = self._resolve_key(key)
        if self._is_reserved_root_key(target_key):
            print(f"[!] Key or Index '{key}' not found here.")
            return
        # We need the raw node to access _meta
        current = self.current_path + [target_key]
        raw_node = self.manager.get_value(current, raw=True)
        
        if raw_node is None:
            print(f"[!] Key or Index '{key}' not found here.")
            return
            
        if isinstance(raw_node, dict) and "_meta" in raw_node:
            meta = raw_node["_meta"]
            print(f"\nMetadata for '{target_key}':")
            print(f"  Created At: {meta.get('created_at', 'N/A')}")
            print(f"  Updated At: {meta.get('updated_at', 'N/A')}")
        else:
            print(f"\n[i] No metadata available for '{target_key}' (likely a legacy or pure directory node).")

    def cmd_stats(self):
        """Displays statistics about the current database."""
        stats = self.manager.get_stats()
        print("\n=== Vault Statistics ===")
        print(f"  Total Directories: {stats['total_dirs']}")
        print(f"  Total Keys/Values: {stats['total_keys']}")
        print(f"  Maximum Tree Depth: {stats['max_depth']}")
        
        size_bytes = stats['estimated_size_bytes']
        if size_bytes < 1024:
            size_str = f"{size_bytes} B"
        elif size_bytes < 1024 * 1024:
            size_str = f"{size_bytes / 1024:.2f} KB"
        else:
            size_str = f"{size_bytes / (1024 * 1024):.2f} MB"
            
        print(f"  Estimated DB Size: {size_str}")

    def cmd_export(self, args: list):
        """
        Exports a node to a separate encrypted file.
        Syntax: export <key/id> <filename>
        """
        if len(args) < 2:
            print("[!] Usage: export <key_name or id> <filename>")
            return
        
        target = args[0]
        filename = args[1]
        
        if not filename.endswith(".crp"):
             filename += ".crp"

        if os.path.exists(filename):
             print(f"[!] File '{filename}' already exists. Aborting.")
             return
             
        target_key = self._resolve_key(target)
        node = self._get_current_node()
        
        if self._is_reserved_root_key(target_key, node=node) or not isinstance(node, dict) or target_key not in node:
            print(f"[!] Key or Index '{target}' not found here.")
            return
            
        full_path = self.current_path + [target_key]
        
        print("=== Encrypting Exported File ===")
        export_password = getpass.getpass("Enter password for the export file: ")
        if not export_password:
             print("[!] Password cannot be empty.")
             return
             
        if self.manager.export_branch(full_path, export_password, filename):
            print(f"[+] Successfully exported '{target_key}' to '{filename}'.")
        else:
            print("[!] Failed to export branch.")

    def cmd_import(self, args: list):
        """
        Imports an encrypted file into the current directory.
        Syntax: import <filename>
        """
        if len(args) < 1:
            print("[!] Usage: import <filename>")
            return
            
        filename = args[0]
        if not os.path.exists(filename):
             print(f"[!] File '{filename}' does not exist.")
             return
             
        print("=== Decrypting Import File ===")
        import_password = getpass.getpass("Enter password for the import file: ")
        
        if self.manager.import_branch(filename, import_password, self.current_path):
             print(f"[+] Successfully imported '{filename}' into current path. Remember to 'save'.")
        else:
             print("[!] Failed to import file. Incorrect password or corrupted data.")

    def cmd_help(self):
        """Prints available commands."""
        print("\nCommands:")
        print("  ls [--tree|--tr] [-m|--mask]           - List keys (use -m to mask values in tree view)")
        print("  cd <key/id>                            - Move into a key (use 'cd ..' to go back)")
        print("  mkdir <key>                            - Create a new empty nested directory")
        print("  find <q> [-k] [-v] [-s]                - Search vault (mask values unless -s is set)")
        print("  get <key/id> [-r|--reveal] [-c|--copy] - View a key's value (masked by default) and optionally copy to clipboard")
        print("  info <key/id>                          - View metadata (created_at, updated_at) for a node")
        print("  genpass [len] [-ns] [-nn] [-s <k>]     - Generate a strong password")
        print("  set <k> <v>                            - Set a value at the current path")
        print("  rename <k/id> <new_k>                  - Rename a key or directory")
        print("  copy <k/id>                            - Copy a key or directory to clipboard")
        print("  cut <k/id>                             - Cut a key or directory to clipboard")
        print("  paste [new]                            - Paste item into current path (optional new name)")
        print("  rm <key>                               - Delete a key or directory (Requires precise literal name)")
        print("  passwd <new_file>                      - Export vault to a new file with a new password")
        print("  export <k/id> <file>                   - Export a node to a separate encrypted file")
        print("  import <file>                          - Import an encrypted file into the current path")
        print("  save                                   - Encrypt and commit changes to disk (atomic write + .bak backup)")
        print("  stats                                  - View vault statistics (dirs, keys, depth, size)")
        print("  clear                                  - Clear the terminal screen")
        print("  exit                                   - Exit the manager")
        print("\nNotes:")
        print(f"  - 'get -c' auto-clears the clipboard after {self.clipboard_clear_seconds}s if unchanged (OS clipboard history/cloud sync may retain copies).")
        print("  - 'save' writes atomically via a validated temp file and preserves a .bak backup of the previous vault.")
        print(f"  - Security: The {self.max_login_attempts}-attempt lockout is interactive-only; use a strong Master Password against offline attacks.")

    def run(self):
        """Main execution loop for the CLI interaction."""
        if not self.authenticate():
            return

        self.cmd_help()

        try:
            while True:
                try:
                    self._print_prompt()
                    raw_line = input().strip()
                    if not raw_line:
                        continue

                    user_input = raw_line.split(maxsplit=2)
                    cmd = user_input[0].lower()

                    if cmd == "exit":
                        if self.manager.has_unsaved_changes:
                            print("[⚠️ WARNING] You have unsaved changes in memory!")
                            confirm = input("--> Are you sure you want to exit without saving? (y/N): ").strip().lower()
                            if confirm not in ("y", "yes"):
                                print("[-] Exit aborted. Use 'save' to persist your changes.")
                                continue

                        print("Exiting.")
                        break
                    elif cmd == "ls":
                        raw_args = raw_line.split()[1:]
                        tree_mode = False
                        mask_values = False
                        invalid_flag = False
                        for arg in raw_args:
                            if arg.lower() in ("--tree", "--tr"):
                                tree_mode = True
                            elif arg.lower() in ("-m", "--mask"):
                                mask_values = True
                            else:
                                print(f"[!] Unknown option '{arg}'. Usage: ls [--tree | --tr] [-m | --mask]")
                                invalid_flag = True
                                break
                        if not invalid_flag:
                            self.cmd_ls(tree_mode=tree_mode, mask_values=mask_values)
                    elif cmd == "help":
                        self.cmd_help()
                    elif cmd == "stats":
                        self.cmd_stats()
                    elif cmd == "clear":
                        self._clear_screen()
                    elif cmd == "cd":
                        if len(user_input) < 2:
                            print("[!] Usage: cd <key_name or id> or cd ..")
                        else:
                            self.cmd_cd(user_input[1])
                    elif cmd == "mkdir":
                        if len(user_input) < 2:
                            print("[!] Usage: mkdir <key_name>")
                        else:
                            self.cmd_mkdir(user_input[1])
                    elif cmd == "find":
                        raw_args = raw_line.split()[1:]
                        self.cmd_find(raw_args)
                    elif cmd == "info":
                        if len(user_input) < 2:
                            print("[!] Usage: info <key_name or id>")
                        else:
                            self.cmd_info(user_input[1])
                    elif cmd == "get":
                        raw_args = raw_line.split()[1:]
                        if not raw_args:
                            print("[!] Usage: get <key_name or id> [-r | --reveal] [-c | --copy]")
                            continue
                        
                        target_key = raw_args[0]
                        reveal = False
                        copy_to_clipboard = False
                        
                        for arg in raw_args[1:]:
                            if arg.lower() in ("-r", "--reveal"):
                                reveal = True
                            elif arg.lower() in ("-c", "--copy"):
                                copy_to_clipboard = True
                            else:
                                print(f"[!] Unknown option '{arg}'.")
                        
                        self.cmd_get(target_key, reveal=reveal, copy_to_clipboard=copy_to_clipboard)
                    elif cmd == "genpass":
                        # Extract all arguments following the 'genpass' command
                        raw_args = raw_line.split()[1:]
                        self.cmd_genpass(raw_args)
                    elif cmd == "set":
                        if len(user_input) < 3:
                            print("[!] Usage: set <key_name or id> <value>")
                        else:
                            self.cmd_set(user_input[1], user_input[2])
                    elif cmd == "rename":
                        if len(user_input) < 3:
                            print("[!] Usage: rename <key_name or id> <new_key_name>")
                        else:
                            self.cmd_rename(user_input[1], user_input[2])
                    elif cmd == "copy":
                        if len(user_input) < 2:
                            print("[!] Usage: copy <key_name or id>")
                        else:
                            self.cmd_copy(user_input[1])
                    elif cmd == "cut":
                        if len(user_input) < 2:
                            print("[!] Usage: cut <key_name or id>")
                        else:
                            self.cmd_cut(user_input[1])
                    elif cmd == "paste":
                        if len(user_input) > 2:
                            print("[!] Usage: paste [new_key_name] (key names cannot contain spaces)")
                        else:
                            new_name = user_input[1] if len(user_input) == 2 else None
                            self.cmd_paste(new_name)
                    elif cmd == "rm":
                        if len(user_input) < 2:
                            print("[!] Usage: rm <exact_key_name>")
                        else:
                            self.cmd_rm(user_input[1])
                    elif cmd == "passwd":
                        if len(user_input) < 2:
                            print("[!] Usage: passwd <new_vault_filename>")
                        else:
                            self.cmd_passwd(user_input[1])
                    elif cmd == "export":
                        raw_args = raw_line.split()[1:]
                        self.cmd_export(raw_args)
                    elif cmd == "import":
                        raw_args = raw_line.split()[1:]
                        self.cmd_import(raw_args)
                    elif cmd == "save":
                        self.manager.save_file(self.master_password)
                        print("[+] Database encrypted and safely written to disk.")
                    else:
                        print("[!] Unknown command. Type 'help' for available options.")

                except (KeyboardInterrupt, EOFError):
                    print("\nSession interrupted. Exiting safely.")
                    break
        finally:
            self._cancel_clipboard_timer()


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("[!] Error: Missing database name argument.")
        print("[-] Usage: python main.py <database_name>")
        sys.exit(1)

    target_file = sys.argv[1].strip()

    if not target_file.endswith(".crp"):
        target_file += ".crp"

    manager = SecureBackupManager(target_file)
    cli = SecureBackupCLI(manager)
    cli.run()
