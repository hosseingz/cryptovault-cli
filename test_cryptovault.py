import base64
import datetime
import hashlib
import io
import json
import os
import shutil
import string
import sys
import tempfile
import types
import unittest
import uuid
from unittest.mock import MagicMock, patch

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

import main as cv


def _build_legacy_v1_payload(data: dict, password: str) -> bytes:
    """Create a legacy V1 vault payload (16-byte salt + PBKDF2HMAC 600k + Fernet)."""
    salt = b"0123456789abcdef"
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=600000,
    )
    key = base64.urlsafe_b64encode(kdf.derive(password.encode("utf-8")))
    ciphertext = Fernet(key).encrypt(json.dumps(data).encode("utf-8"))
    return salt + ciphertext


def _build_pre_step4_v2_payload(data: dict, password: str) -> bytes:
    """Create a pre-Step-4 V2 vault payload (CRP2 + 16-byte salt + Scrypt + Fernet, no _vault_meta)."""
    salt = b"fedcba9876543210"
    kdf = Scrypt(salt=salt, length=32, n=2**17, r=8, p=1)
    key = base64.urlsafe_b64encode(kdf.derive(password.encode("utf-8")))
    ciphertext = Fernet(key).encrypt(json.dumps(data).encode("utf-8"))
    return b"CRP2" + salt + ciphertext


class TestSecureBackupManagerCryptoAndPersistence(unittest.TestCase):
    """Tests for V2 Scrypt encryption, V1 migration, atomic save, .bak, and export/import."""

    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.vault_path = os.path.join(self.tmpdir.name, "vault.crp")
        self.state_path = os.path.join(self.tmpdir.name, "state.json")
        self.password = "MasterPass!123"

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_v2_create_save_load_roundtrip(self):
        mgr = cv.SecureBackupManager(self.vault_path, state_filepath=self.state_path)
        mgr.create_directory(["work"])
        mgr.set_value(["work", "email"], "user@example.com")
        mgr.set_value(["pin"], "4321")

        mgr.save_file(self.password)
        self.assertFalse(mgr.has_unsaved_changes)
        self.assertTrue(os.path.exists(self.vault_path))

        with open(self.vault_path, "rb") as f:
            raw = f.read()
        self.assertTrue(raw.startswith(b"CRP2"))

        loader = cv.SecureBackupManager(self.vault_path, state_filepath=self.state_path)
        self.assertTrue(loader.load_file(self.password))
        self.assertFalse(loader.has_unsaved_changes)
        self.assertEqual(loader.get_value(["work", "email"]), "user@example.com")
        self.assertEqual(loader.get_value(["pin"]), "4321")

    def test_load_file_edge_cases_and_wrong_password(self):
        # Non-existent file initializes empty data and returns True
        missing_mgr = cv.SecureBackupManager(self.vault_path, state_filepath=self.state_path)
        self.assertTrue(missing_mgr.load_file(self.password))
        self.assertEqual(missing_mgr.data, {})

        # Truncated (< 16 bytes) and truncated CRP2 (< 20 bytes) return False
        with open(self.vault_path, "wb") as f:
            f.write(b"short")
        self.assertFalse(missing_mgr.load_file(self.password))

        with open(self.vault_path, "wb") as f:
            f.write(b"CRP2" + b"12345678")
        self.assertFalse(missing_mgr.load_file(self.password))

        # Wrong password on valid V2 vault returns False
        mgr = cv.SecureBackupManager(self.vault_path, state_filepath=self.state_path)
        mgr.set_value(["secret"], "value")
        mgr.save_file(self.password)

        bad_loader = cv.SecureBackupManager(self.vault_path, state_filepath=self.state_path)
        self.assertFalse(bad_loader.load_file("WrongPassword!"))

    def test_legacy_v1_load_and_upgrade_to_v2_preserves_bak(self):
        legacy_data = {
            "legacy_key": {
                "_meta": {"created_at": "2024-01-01T00:00:00", "updated_at": "2024-01-01T00:00:00"},
                "value": "old_secret",
            }
        }
        v1_bytes = _build_legacy_v1_payload(legacy_data, self.password)
        with open(self.vault_path, "wb") as f:
            f.write(v1_bytes)

        mgr = cv.SecureBackupManager(self.vault_path, state_filepath=self.state_path)
        with patch("sys.stdout", new_callable=io.StringIO) as stdout:
            self.assertTrue(mgr.load_file(self.password))
        self.assertIn("legacy PBKDF2 format", stdout.getvalue())
        self.assertEqual(mgr.get_value(["legacy_key"]), "old_secret")

        # Save upgrades to V2 CRP2 and writes original V1 bytes to .bak
        mgr.save_file(self.password)
        with open(self.vault_path, "rb") as f:
            upgraded_bytes = f.read()
        self.assertTrue(upgraded_bytes.startswith(b"CRP2"))

        bak_path = self.vault_path + ".bak"
        self.assertTrue(os.path.exists(bak_path))
        with open(bak_path, "rb") as f:
            self.assertEqual(f.read(), v1_bytes)

        # Upgraded file still loads cleanly
        reloaded = cv.SecureBackupManager(self.vault_path, state_filepath=self.state_path)
        self.assertTrue(reloaded.load_file(self.password))
        self.assertEqual(reloaded.get_value(["legacy_key"]), "old_secret")

    def test_overwrite_existing_vault_creates_bak_with_previous_version(self):
        mgr = cv.SecureBackupManager(self.vault_path, state_filepath=self.state_path)
        mgr.set_value(["k1"], "v1")
        mgr.save_file(self.password)
        self.assertFalse(os.path.exists(self.vault_path + ".bak"))

        with open(self.vault_path, "rb") as f:
            first_bytes = f.read()

        mgr.set_value(["k1"], "v2")
        mgr.save_file(self.password, create_backup=True)

        with open(self.vault_path + ".bak", "rb") as f:
            self.assertEqual(f.read(), first_bytes)

        loader = cv.SecureBackupManager(self.vault_path, state_filepath=self.state_path)
        self.assertTrue(loader.load_file(self.password))
        self.assertEqual(loader.get_value(["k1"]), "v2")

    def test_atomic_save_failure_in_validate_preserves_original_and_cleans_tmp(self):
        mgr = cv.SecureBackupManager(self.vault_path, state_filepath=self.state_path)
        mgr.set_value(["k1"], "original")
        mgr.save_file(self.password)

        with open(self.vault_path, "rb") as f:
            original_bytes = f.read()

        mgr.set_value(["k1"], "modified")
        self.assertTrue(mgr.has_unsaved_changes)

        with patch.object(mgr, "_validate_v2_file", side_effect=ValueError("corrupt tmp")):
            with self.assertRaises(ValueError):
                mgr.save_file(self.password)

        self.assertTrue(mgr.has_unsaved_changes)
        with open(self.vault_path, "rb") as f:
            self.assertEqual(f.read(), original_bytes)

        tmp_files = [fn for fn in os.listdir(self.tmpdir.name) if fn.endswith(".tmp")]
        self.assertEqual(tmp_files, [])

    def test_atomic_save_failure_during_write_preserves_original_and_cleans_tmp(self):
        mgr = cv.SecureBackupManager(self.vault_path, state_filepath=self.state_path)
        mgr.set_value(["k1"], "original")
        mgr.save_file(self.password)

        with open(self.vault_path, "rb") as f:
            original_bytes = f.read()

        mgr.set_value(["k1"], "modified")
        with patch("main.os.fsync", side_effect=OSError("disk error")):
            with self.assertRaises(OSError):
                mgr.save_file(self.password)

        self.assertTrue(mgr.has_unsaved_changes)
        with open(self.vault_path, "rb") as f:
            self.assertEqual(f.read(), original_bytes)

        tmp_files = [fn for fn in os.listdir(self.tmpdir.name) if fn.endswith(".tmp")]
        self.assertEqual(tmp_files, [])

    def test_atomic_save_backup_failure_preserves_original_and_cleans_tmp(self):
        mgr = cv.SecureBackupManager(self.vault_path, state_filepath=self.state_path)
        mgr.set_value(["k1"], "original")
        mgr.save_file(self.password)

        with open(self.vault_path, "rb") as f:
            original_bytes = f.read()

        mgr.set_value(["k1"], "modified")
        with patch("main.shutil.copy2", side_effect=OSError("backup failed")):
            with self.assertRaises(OSError):
                mgr.save_file(self.password, create_backup=True)

        self.assertTrue(mgr.has_unsaved_changes)
        with open(self.vault_path, "rb") as f:
            self.assertEqual(f.read(), original_bytes)

        tmp_files = [fn for fn in os.listdir(self.tmpdir.name) if fn.endswith(".tmp")]
        self.assertEqual(tmp_files, [])

    def test_export_and_import_branch_root_and_nested(self):
        src = cv.SecureBackupManager(self.vault_path, state_filepath=self.state_path)
        src.create_directory(["finance", "bank"])
        src.set_value(["finance", "bank", "pin"], "9999")
        src.set_value(["root_note"], "hello")

        nested_export = os.path.join(self.tmpdir.name, "nested.crp")
        root_export = os.path.join(self.tmpdir.name, "root.crp")

        self.assertTrue(src.export_branch(["finance"], "exp_pwd", nested_export))
        self.assertTrue(src.export_branch(["root_note"], "exp_pwd", root_export))

        dst = cv.SecureBackupManager(os.path.join(self.tmpdir.name, "dst.crp"), state_filepath=self.state_path)
        # Import nested branch into a nested destination
        self.assertTrue(dst.import_branch(nested_export, "exp_pwd", ["imported"]))
        self.assertTrue(dst.has_unsaved_changes)
        self.assertEqual(dst.get_value(["imported", "bank", "pin"]), "9999")

        # Import into root
        dst_root = cv.SecureBackupManager(os.path.join(self.tmpdir.name, "dst_root.crp"), state_filepath=self.state_path)
        self.assertTrue(dst_root.import_branch(nested_export, "exp_pwd", []))
        self.assertEqual(dst_root.get_value(["bank", "pin"]), "9999")

        # Import single wrapped value into a key path
        self.assertTrue(dst_root.import_branch(root_export, "exp_pwd", ["copied_note"]))
        self.assertEqual(dst_root.get_value(["copied_note"]), "hello")

    def test_export_and_import_branch_failures_and_cleanup(self):
        mgr = cv.SecureBackupManager(self.vault_path, state_filepath=self.state_path)
        mgr.set_value(["item"], "val")

        export_path = os.path.join(self.tmpdir.name, "fail_export.crp")

        # Missing branch
        self.assertFalse(mgr.export_branch(["missing"], "pwd", export_path))
        self.assertFalse(os.path.exists(export_path))

        # Failed export during save_file leaves no partial file or .bak or .tmp
        with patch.object(cv.SecureBackupManager, "save_file", side_effect=RuntimeError("boom")):
            self.assertFalse(mgr.export_branch(["item"], "pwd", export_path))
        self.assertFalse(os.path.exists(export_path))
        self.assertFalse(os.path.exists(export_path + ".bak"))
        self.assertEqual([fn for fn in os.listdir(self.tmpdir.name) if fn.endswith(".tmp")], [])

        # Wrong password on import_branch
        good_export = os.path.join(self.tmpdir.name, "good_export.crp")
        self.assertTrue(mgr.export_branch(["item"], "right_pwd", good_export))
        target = cv.SecureBackupManager(os.path.join(self.tmpdir.name, "target.crp"), state_filepath=self.state_path)
        self.assertFalse(target.import_branch(good_export, "wrong_pwd", []))
        self.assertEqual(target.data, {})


class TestSecureBackupManagerDataTree(unittest.TestCase):
    """Tests for data tree operations, metadata, search, and stats."""

    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.state_path = os.path.join(self.tmpdir.name, "state.json")
        self.mgr = cv.SecureBackupManager(
            os.path.join(self.tmpdir.name, "vault.crp"),
            state_filepath=self.state_path,
        )

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_set_value_new_and_update_preserves_created_at(self):
        t1 = datetime.datetime(2025, 1, 1, 10, 0, 0)
        t2 = datetime.datetime(2025, 1, 2, 12, 30, 0)

        with patch("main.datetime.datetime") as mock_dt:
            mock_dt.now.return_value = t1
            self.mgr.set_value(["work", "slack"], "pw1")

        raw1 = self.mgr.get_value(["work", "slack"], raw=True)
        self.assertEqual(raw1["_meta"]["created_at"], t1.isoformat())
        self.assertEqual(raw1["_meta"]["updated_at"], t1.isoformat())
        self.assertEqual(raw1["value"], "pw1")
        self.assertTrue(self.mgr.has_unsaved_changes)

        with patch("main.datetime.datetime") as mock_dt:
            mock_dt.now.return_value = t2
            self.mgr.set_value(["work", "slack"], "pw2")

        raw2 = self.mgr.get_value(["work", "slack"], raw=True)
        self.assertEqual(raw2["_meta"]["created_at"], t1.isoformat())
        self.assertEqual(raw2["_meta"]["updated_at"], t2.isoformat())
        self.assertEqual(self.mgr.get_value(["work", "slack"]), "pw2")

    def test_get_value_unwrapped_raw_and_missing(self):
        self.mgr.set_value(["a", "b"], "secret")
        self.assertEqual(self.mgr.get_value(["a", "b"]), "secret")
        raw = self.mgr.get_value(["a", "b"], raw=True)
        self.assertIn("_meta", raw)
        self.assertEqual(raw["value"], "secret")
        self.assertIsNone(self.mgr.get_value(["a", "nonexistent"]))
        self.assertIsNone(self.mgr.get_value(["missing_root"]))

    def test_create_directory_and_remove_value(self):
        self.mgr.create_directory(["social", "github"])
        self.assertTrue(self.mgr.has_unsaved_changes)
        self.assertEqual(self.mgr.get_value(["social", "github"]), {})

        self.mgr.has_unsaved_changes = False
        self.assertTrue(self.mgr.remove_value(["social", "github"]))
        self.assertTrue(self.mgr.has_unsaved_changes)
        self.assertIsNone(self.mgr.get_value(["social", "github"]))

        self.assertFalse(self.mgr.remove_value([]))
        self.assertFalse(self.mgr.remove_value(["social", "missing"]))

    def test_rename_value_success_collision_and_missing(self):
        self.mgr.set_value(["dir", "old_k"], "v1")
        self.mgr.set_value(["dir", "existing"], "v2")
        self.mgr.has_unsaved_changes = False

        self.assertTrue(self.mgr.rename_value(["dir"], "old_k", "new_k"))
        self.assertTrue(self.mgr.has_unsaved_changes)
        self.assertIsNone(self.mgr.get_value(["dir", "old_k"]))
        self.assertEqual(self.mgr.get_value(["dir", "new_k"]), "v1")

        # Collision
        self.assertFalse(self.mgr.rename_value(["dir"], "new_k", "existing"))
        # Missing key or missing path
        self.assertFalse(self.mgr.rename_value(["dir"], "nope", "other"))
        self.assertFalse(self.mgr.rename_value(["missing_dir"], "a", "b"))

    def test_search_keys_values_and_both(self):
        self.mgr.create_directory(["alpha_dir"])
        self.mgr.set_value(["alpha_dir", "token"], "my_alpha_secret")
        self.mgr.set_value(["alpha_dir", "alpha_key"], "alpha_val")
        self.mgr.set_value(["other"], "plain")

        by_key = self.mgr.search("alpha", search_keys=True, search_values=False)
        self.assertEqual(
            [(r["path"], r["type"], r["match_in"]) for r in by_key],
            [(["alpha_dir"], "DIR", "KEY"), (["alpha_dir", "alpha_key"], "VAL", "KEY")],
        )

        by_val = self.mgr.search("alpha", search_keys=False, search_values=True)
        self.assertEqual(
            [(r["path"], r["match_in"]) for r in by_val],
            [(["alpha_dir", "token"], "VAL"), (["alpha_dir", "alpha_key"], "VAL")],
        )

        by_both = self.mgr.search("alpha", search_keys=True, search_values=True)
        match_map = {tuple(r["path"]): r["match_in"] for r in by_both}
        self.assertEqual(match_map[("alpha_dir",)], "KEY")
        self.assertEqual(match_map[("alpha_dir", "token")], "VAL")
        self.assertEqual(match_map[("alpha_dir", "alpha_key")], "BOTH")

    def test_get_stats(self):
        empty_stats = self.mgr.get_stats()
        self.assertEqual(empty_stats["total_dirs"], 0)
        self.assertEqual(empty_stats["total_keys"], 0)
        self.assertEqual(empty_stats["max_depth"], 0)

        self.mgr.create_directory(["a", "b"])
        self.mgr.set_value(["a", "b", "k1"], "v1")
        self.mgr.set_value(["root_k"], "v0")

        stats = self.mgr.get_stats()
        self.assertEqual(stats["total_dirs"], 2)
        self.assertEqual(stats["total_keys"], 2)
        self.assertEqual(stats["max_depth"], 2)
        self.assertEqual(stats["estimated_size_bytes"], len(json.dumps(self.mgr.data).encode("utf-8")))


class TestSecureBackupCLI(unittest.TestCase):
    """Tests for SecureBackupCLI commands, navigation, security, and edge cases."""

    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.vault_path = os.path.join(self.tmpdir.name, "cli_vault.crp")
        self.state_path = os.path.join(self.tmpdir.name, "state.json")
        self.mgr = cv.SecureBackupManager(self.vault_path, state_filepath=self.state_path)
        self.cli = cv.SecureBackupCLI(self.mgr)
        self.cli.master_password = "MasterPassword1!"

    def tearDown(self):
        self.cli._cancel_clipboard_timer()
        self.tmpdir.cleanup()

    def test_authenticate_success(self):
        with patch.object(self.mgr, "load_file", return_value=True) as mock_load, \
             patch("main.getpass.getpass", return_value="secret123"), \
             patch("main.time.sleep"):
            with patch("sys.stdout", new_callable=io.StringIO) as out:
                result = self.cli.authenticate()
        self.assertTrue(result)
        self.assertEqual(self.cli.master_password, "secret123")
        mock_load.assert_called_once_with("secret123")
        self.assertIn("Access Granted", out.getvalue())

    def test_authenticate_lockout_after_max_attempts(self):
        with patch.object(self.mgr, "load_file", return_value=False), \
             patch("main.getpass.getpass", side_effect=["bad"] * 5), \
             patch("main.time.sleep") as mock_sleep:
            with patch("sys.stdout", new_callable=io.StringIO) as out:
                result = self.cli.authenticate()

        self.assertFalse(result)
        self.assertIn("Maximum login attempts (5) exceeded", out.getvalue())
        # Verify exponential backoff sleeps (1, 2, 4, 8) occurred among sleep calls
        sleep_args = [call.args[0] for call in mock_sleep.call_args_list]
        for backoff in (1, 2, 4, 8):
            self.assertIn(backoff, sleep_args)

    def test_cmd_cd_navigation(self):
        self.mgr.create_directory(["alpha", "sub"])
        self.mgr.create_directory(["beta"])
        self.mgr.set_value(["leaf"], "val")

        # Relative and numeric index
        self.cli.cmd_cd("1")  # alpha (sorted first dir)
        self.assertEqual(self.cli.current_path, ["alpha"])

        self.cli.cmd_cd("sub")
        self.assertEqual(self.cli.current_path, ["alpha", "sub"])

        self.cli.cmd_cd("..")
        self.assertEqual(self.cli.current_path, ["alpha"])

        # Absolute and ~ and /
        self.cli.cmd_cd("/beta")
        self.assertEqual(self.cli.current_path, ["beta"])

        self.cli.cmd_cd("~")
        self.assertEqual(self.cli.current_path, [])

        self.cli.cmd_cd("alpha/./sub")
        self.assertEqual(self.cli.current_path, ["alpha", "sub"])

        self.cli.cmd_cd("/")
        self.assertEqual(self.cli.current_path, [])

        # Invalid path and cd into value
        with patch("sys.stdout", new_callable=io.StringIO) as out:
            self.cli.cmd_cd("nonexistent")
            self.cli.cmd_cd("leaf")
        self.assertEqual(self.cli.current_path, [])
        self.assertIn("not found", out.getvalue())
        self.assertIn("not a directory", out.getvalue())

    def test_cmd_ls_modes(self):
        with patch("sys.stdout", new_callable=io.StringIO) as out:
            self.cli.cmd_ls()
        self.assertIn("(empty directory)", out.getvalue())

        self.mgr.create_directory(["work"])
        self.mgr.set_value(["work", "api_key"], "secret_tok")
        self.mgr.set_value(["note"], "hello")

        with patch("sys.stdout", new_callable=io.StringIO) as out:
            self.cli.cmd_ls()
        normal_out = out.getvalue()
        self.assertIn("1. [DIR] work", normal_out)
        self.assertIn("2. [VAL] note", normal_out)

        with patch("sys.stdout", new_callable=io.StringIO) as out:
            self.cli.cmd_ls(tree_mode=True, mask_values=False)
        self.assertIn("secret_tok", out.getvalue())

        with patch("sys.stdout", new_callable=io.StringIO) as out:
            self.cli.cmd_ls(tree_mode=True, mask_values=True)
        masked_out = out.getvalue()
        self.assertNotIn("secret_tok", masked_out)
        self.assertIn("********", masked_out)

    def test_cmd_mkdir(self):
        with patch("sys.stdout", new_callable=io.StringIO):
            self.cli.cmd_mkdir("social")
        self.assertEqual(self.mgr.get_value(["social"]), {})

        # Duplicate refused
        with patch("sys.stdout", new_callable=io.StringIO) as out:
            self.cli.cmd_mkdir("social")
        self.assertIn("already exists", out.getvalue())

    def test_cmd_get_masked_reveal_and_copy(self):
        self.mgr.set_value(["gmail"], "s3cr3t")
        fake_pyperclip = types.SimpleNamespace(copy=MagicMock())

        with patch("sys.stdout", new_callable=io.StringIO) as out:
            self.cli.cmd_get("gmail")
        self.assertIn("gmail: ********", out.getvalue())
        self.assertNotIn("s3cr3t", out.getvalue())

        with patch.dict(sys.modules, {"pyperclip": fake_pyperclip}):
            with patch("sys.stdout", new_callable=io.StringIO) as out:
                self.cli.cmd_get("gmail", reveal=True, copy_to_clipboard=True)
        self.assertIn("gmail: s3cr3t", out.getvalue())
        fake_pyperclip.copy.assert_called_once_with("s3cr3t")

        with patch("sys.stdout", new_callable=io.StringIO) as out:
            self.cli.cmd_get("missing")
        self.assertIn("not found", out.getvalue())

    def test_cmd_set_new_and_overwrite(self):
        with patch("sys.stdout", new_callable=io.StringIO):
            self.cli.cmd_set("token", "abc")
        self.assertEqual(self.mgr.get_value(["token"]), "abc")

        # Cancel overwrite
        with patch("builtins.input", return_value="n") as mock_input, \
             patch("sys.stdout", new_callable=io.StringIO) as out:
            self.cli.cmd_set("token", "xyz")
        prompt_text = mock_input.call_args[0][0]
        self.assertNotIn("abc", prompt_text)
        self.assertNotIn("abc", out.getvalue())
        self.assertEqual(self.mgr.get_value(["token"]), "abc")
        self.assertIn("Update cancelled", out.getvalue())

        # Confirm overwrite
        with patch("builtins.input", return_value="y"), \
             patch("sys.stdout", new_callable=io.StringIO):
            self.cli.cmd_set("token", "xyz")
        self.assertEqual(self.mgr.get_value(["token"]), "xyz")

        # Cannot overwrite directory
        self.mgr.create_directory(["mydir"])
        with patch("sys.stdout", new_callable=io.StringIO) as out:
            self.cli.cmd_set("mydir", "val")
        self.assertIn("Cannot overwrite a directory", out.getvalue())

    def test_cmd_rename_validation_and_success(self):
        self.mgr.set_value(["k1"], "v1")
        self.mgr.set_value(["k2"], "v2")

        for invalid in ("", "   ", "bad/name", "has space", "k1", "k2"):
            with patch("sys.stdout", new_callable=io.StringIO):
                self.cli.cmd_rename("k1", invalid)
            self.assertIn("k1", self.mgr.data)

        with patch("sys.stdout", new_callable=io.StringIO):
            self.cli.cmd_rename("k1", "k1_renamed")
        self.assertNotIn("k1", self.mgr.data)
        self.assertEqual(self.mgr.get_value(["k1_renamed"]), "v1")

    def test_cmd_copy_cut_paste_and_self_descendant_prevention(self):
        self.mgr.create_directory(["src_dir", "child"])
        self.mgr.create_directory(["dest_dir"])
        self.mgr.set_value(["src_dir", "secret"], "pw")

        # Copy value to dest_dir
        self.cli.cmd_cd("/src_dir")
        with patch("sys.stdout", new_callable=io.StringIO):
            self.cli.cmd_copy("secret")
            self.cli.cmd_cd("/dest_dir")
            self.cli.cmd_paste("secret_copy")

        self.assertIn("secret", self.mgr.data["src_dir"])
        self.assertIn("secret_copy", self.mgr.data["dest_dir"])
        self.assertEqual(self.mgr.get_value(["dest_dir", "secret_copy"]), "pw")
        with patch("sys.stdout", new_callable=io.StringIO) as out:
            self.cli.cmd_get("secret_copy", reveal=True)
        self.assertIn("pw", out.getvalue())
        self.assertNotIn("_meta", out.getvalue())
        self.assertIsNotNone(self.cli.clipboard)

        # Modifying source must not affect copied destination
        self.mgr.set_value(["src_dir", "secret"], "pw_changed")
        self.assertEqual(self.mgr.get_value(["dest_dir", "secret_copy"]), "pw")
        self.mgr.set_value(["src_dir", "secret"], "pw")

        # Self-descendant cut prevention
        self.cli.cmd_cd("/")
        with patch("sys.stdout", new_callable=io.StringIO) as out:
            self.cli.cmd_cut("src_dir")
            self.cli.cmd_cd("/src_dir/child")
            self.cli.cmd_paste()
        self.assertIn("Cannot move a directory into itself", out.getvalue())
        self.assertIn("src_dir", self.mgr.data)

        # Same-location cut no-op
        self.cli.cmd_cd("/")
        with patch("sys.stdout", new_callable=io.StringIO) as out:
            self.cli.cmd_paste()
        self.assertIn("Nothing moved", out.getvalue())
        self.assertIsNone(self.cli.clipboard)

        # Cut value and paste into dest_dir
        self.cli.cmd_cd("/src_dir")
        with patch("sys.stdout", new_callable=io.StringIO):
            self.cli.cmd_cut("secret")
            self.cli.cmd_cd("/dest_dir")
            self.cli.cmd_paste("secret_moved")
        self.assertNotIn("secret", self.mgr.data["src_dir"])
        self.assertIn("secret_moved", self.mgr.data["dest_dir"])
        self.assertEqual(self.mgr.get_value(["dest_dir", "secret_moved"]), "pw")
        self.assertIsNone(self.cli.clipboard)

    def test_cmd_copy_and_cut_paste_directory_preserves_structure(self):
        self.mgr.create_directory(["src_folder", "sub"])
        self.mgr.set_value(["src_folder", "k1"], "v1")
        self.mgr.set_value(["src_folder", "sub", "k2"], "v2")
        self.mgr.create_directory(["dest_root"])

        # Copy directory into dest_root
        self.cli.cmd_cd("/")
        with patch("sys.stdout", new_callable=io.StringIO):
            self.cli.cmd_copy("src_folder")
            self.cli.cmd_cd("/dest_root")
            self.cli.cmd_paste("copied_folder")

        self.assertIn("src_folder", self.mgr.data)
        self.assertIn("copied_folder", self.mgr.data["dest_root"])
        copied_node = self.mgr.data["dest_root"]["copied_folder"]
        self.assertFalse(self.mgr._is_wrapped_value(copied_node))

        # Verify ls shows [DIR] and cd/get work inside copied directory
        with patch("sys.stdout", new_callable=io.StringIO) as out:
            self.cli.cmd_ls()
        self.assertIn("[DIR]", out.getvalue())

        self.cli.cmd_cd("/dest_root/copied_folder")
        self.assertEqual(self.cli.current_path, ["dest_root", "copied_folder"])
        with patch("sys.stdout", new_callable=io.StringIO) as out:
            self.cli.cmd_get("k1", reveal=True)
        self.assertIn("v1", out.getvalue())

        self.cli.cmd_cd("sub")
        self.assertEqual(self.cli.current_path, ["dest_root", "copied_folder", "sub"])
        with patch("sys.stdout", new_callable=io.StringIO) as out:
            self.cli.cmd_get("k2", reveal=True)
        self.assertIn("v2", out.getvalue())

        # Modifying source must not affect copied directory
        self.mgr.set_value(["src_folder", "k1"], "v1_modified")
        self.assertEqual(self.mgr.get_value(["dest_root", "copied_folder", "k1"]), "v1")

        # Cut directory and paste into dest_root
        self.cli.cmd_cd("/")
        with patch("sys.stdout", new_callable=io.StringIO):
            self.cli.cmd_cut("src_folder")
            self.cli.cmd_cd("/dest_root")
            self.cli.cmd_paste("moved_folder")

        self.assertNotIn("src_folder", self.mgr.data)
        self.assertIn("moved_folder", self.mgr.data["dest_root"])
        self.assertFalse(self.mgr._is_wrapped_value(self.mgr.data["dest_root"]["moved_folder"]))
        self.assertEqual(self.mgr.get_value(["dest_root", "moved_folder", "k1"]), "v1_modified")
        self.assertEqual(self.mgr.get_value(["dest_root", "moved_folder", "sub", "k2"]), "v2")
        self.assertIsNone(self.cli.clipboard)

    def test_cmd_rm_confirmations_and_literal_only(self):
        self.mgr.create_directory(["empty_dir"])
        self.mgr.create_directory(["full_dir"])
        self.mgr.set_value(["full_dir", "item"], "v")
        self.mgr.set_value(["leaf"], "v")

        # Numeric index is rejected by rm
        with patch("sys.stdout", new_callable=io.StringIO) as out:
            self.cli.cmd_rm("1")
        self.assertIn("strictly requires literal key names", out.getvalue())

        # Wrong confirmation aborts leaf removal
        with patch("builtins.input", return_value="yes"), \
             patch("sys.stdout", new_callable=io.StringIO):
            self.cli.cmd_rm("leaf")
        self.assertIn("leaf", self.mgr.data)

        # Exact YES removes leaf and empty_dir
        with patch("builtins.input", side_effect=["YES", "YES"]), \
             patch("sys.stdout", new_callable=io.StringIO):
            self.cli.cmd_rm("leaf")
            self.cli.cmd_rm("empty_dir")
        self.assertNotIn("leaf", self.mgr.data)
        self.assertNotIn("empty_dir", self.mgr.data)

        # Non-empty dir rejects YES, accepts DELETE_ALL
        with patch("builtins.input", return_value="YES"), \
             patch("sys.stdout", new_callable=io.StringIO):
            self.cli.cmd_rm("full_dir")
        self.assertIn("full_dir", self.mgr.data)

        with patch("builtins.input", return_value="DELETE_ALL"), \
             patch("sys.stdout", new_callable=io.StringIO):
            self.cli.cmd_rm("full_dir")
        self.assertNotIn("full_dir", self.mgr.data)

    def test_cmd_find_info_stats(self):
        self.mgr.set_value(["github"], "ghp_12345")
        self.mgr.create_directory(["notes"])

        with patch("sys.stdout", new_callable=io.StringIO) as out:
            self.cli.cmd_find(["ghp"])
        self.assertIn("********", out.getvalue())
        self.assertNotIn("ghp_12345", out.getvalue())

        with patch("sys.stdout", new_callable=io.StringIO) as out:
            self.cli.cmd_find(["ghp", "--show", "--vals"])
        self.assertIn("ghp_12345", out.getvalue())

        with patch("sys.stdout", new_callable=io.StringIO) as out:
            self.cli.cmd_info("github")
            self.cli.cmd_info("notes")
            self.cli.cmd_stats()
        info_out = out.getvalue()
        self.assertIn("Created At:", info_out)
        self.assertIn("No metadata available", info_out)
        self.assertIn("Total Directories: 1", info_out)
        self.assertIn("Total Keys/Values: 1", info_out)

    def test_cmd_genpass(self):
        with patch("sys.stdout", new_callable=io.StringIO) as out:
            self.cli.cmd_genpass(["20", "--no-sym", "--no-num", "--set", "gen_key"])
        self.assertIn("Generated Password:", out.getvalue())
        generated = self.mgr.get_value(["gen_key"])
        self.assertIsNotNone(generated)
        self.assertEqual(len(generated), 20)
        allowed = set(string.ascii_letters)
        self.assertTrue(set(generated).issubset(allowed))

        with patch("sys.stdout", new_callable=io.StringIO) as out:
            self.cli.cmd_genpass(["3"])
        self.assertIn("at least 4 characters", out.getvalue())

    def test_cmd_passwd(self):
        self.mgr.set_value(["account"], "secret_pw")
        new_vault = os.path.join(self.tmpdir.name, "migrated")

        # Wrong current password aborts
        with patch("main.getpass.getpass", return_value="WrongCurrent"), \
             patch("sys.stdout", new_callable=io.StringIO) as out:
            self.cli.cmd_passwd(new_vault)
        self.assertIn("Incorrect current password", out.getvalue())
        self.assertFalse(os.path.exists(new_vault + ".crp"))

        # Valid migration creates new .crp file with new password
        with patch("main.getpass.getpass", side_effect=[self.cli.master_password, "NewMaster!2", "NewMaster!2"]), \
             patch("sys.stdout", new_callable=io.StringIO) as out:
            self.cli.cmd_passwd(new_vault)
        self.assertIn("Successfully migrated", out.getvalue())
        self.assertTrue(os.path.exists(new_vault + ".crp"))

        migrated_mgr = cv.SecureBackupManager(new_vault + ".crp", state_filepath=self.state_path)
        self.assertTrue(migrated_mgr.load_file("NewMaster!2"))
        self.assertEqual(migrated_mgr.get_value(["account"]), "secret_pw")

        # Existing target file aborts
        with patch("sys.stdout", new_callable=io.StringIO) as out:
            self.cli.cmd_passwd(new_vault + ".crp")
        self.assertIn("already exists", out.getvalue())

    def test_resolve_key_exact_match_priority(self):
        self.mgr.create_directory(["z_dir"])
        self.mgr.set_value(["1"], "literal_one")
        node = self.cli._get_current_node()

        # Sorted order puts directory "z_dir" at index 1 and "1" at index 2.
        # Exact match for "1" must win over numeric index 1 ("z_dir").
        self.assertEqual(self.cli._resolve_key("1", node), "1")
        self.assertEqual(self.cli._resolve_key("2", node), "1")

    def test_cmd_genpass_defaults_and_missing_set_arg(self):
        with patch("sys.stdout", new_callable=io.StringIO) as out:
            self.cli.cmd_genpass([])
        output = out.getvalue()
        self.assertIn("Generated Password:", output)
        pw = output.split("Generated Password:", 1)[1].strip()
        self.assertEqual(len(pw), 8)
        self.assertTrue(any(c in string.ascii_lowercase for c in pw))
        self.assertTrue(any(c in string.ascii_uppercase for c in pw))
        self.assertTrue(any(c in string.digits for c in pw))
        self.assertTrue(any(c in "!@#$%^&*()-_=+[]{}|;:,.<>?" for c in pw))

        with patch("sys.stdout", new_callable=io.StringIO) as out:
            self.cli.cmd_genpass(["--set"])
        self.assertIn("'--set' requires a target key name", out.getvalue())

    def test_cmd_paste_overwrite_confirmation(self):
        self.mgr.set_value(["src"], "new_val")
        self.mgr.set_value(["dst"], "old_val")

        with patch("sys.stdout", new_callable=io.StringIO):
            self.cli.cmd_copy("src")

        # Cancel overwrite
        with patch("builtins.input", return_value="n") as mock_input, \
             patch("sys.stdout", new_callable=io.StringIO) as out:
            self.cli.cmd_paste("dst")
        prompt_text = mock_input.call_args[0][0]
        self.assertNotIn("old_val", prompt_text)
        self.assertNotIn("_meta", prompt_text)
        self.assertNotIn("old_val", out.getvalue())
        self.assertNotIn("_meta", out.getvalue())
        self.assertIn("Paste cancelled", out.getvalue())
        self.assertEqual(self.mgr.get_value(["dst"]), "old_val")

        # Confirm overwrite
        with patch("builtins.input", return_value="y"), \
             patch("sys.stdout", new_callable=io.StringIO) as out:
            self.cli.cmd_paste("dst")
        self.assertIn("Successfully copied", out.getvalue())
        self.assertEqual(self.mgr.get_value(["dst"]), "new_val")
        raw_dst = self.mgr.get_value(["dst"], raw=True)
        self.assertTrue(self.mgr._is_wrapped_value(raw_dst))
        self.assertIn("updated_at", raw_dst["_meta"])

        # Cut overwrite cancelled must NOT delete source
        self.mgr.set_value(["cut_src"], "keep_me")
        with patch("sys.stdout", new_callable=io.StringIO):
            self.cli.cmd_cut("cut_src")
        with patch("builtins.input", return_value="n"), \
             patch("sys.stdout", new_callable=io.StringIO):
            self.cli.cmd_paste("dst")
        self.assertEqual(self.mgr.get_value(["cut_src"]), "keep_me")
        self.assertEqual(self.mgr.get_value(["dst"]), "new_val")

    def test_cmd_export_and_import_cli(self):
        self.mgr.set_value(["item"], "secret_item")
        export_path = os.path.join(self.tmpdir.name, "cli_export.crp")

        # Empty password aborts
        with patch("main.getpass.getpass", return_value=""), \
             patch("sys.stdout", new_callable=io.StringIO) as out:
            self.cli.cmd_export(["item", export_path])
        self.assertIn("Password cannot be empty", out.getvalue())
        self.assertFalse(os.path.exists(export_path))

        # Successful export
        with patch("main.getpass.getpass", return_value="exp_pass"), \
             patch("sys.stdout", new_callable=io.StringIO) as out:
            self.cli.cmd_export(["item", export_path])
        self.assertIn("Successfully exported", out.getvalue())
        self.assertTrue(os.path.exists(export_path))

        # Import missing file
        missing_path = os.path.join(self.tmpdir.name, "nope.crp")
        with patch("sys.stdout", new_callable=io.StringIO) as out:
            self.cli.cmd_import([missing_path])
        self.assertIn("does not exist", out.getvalue())

        # Import wrong password
        with patch("main.getpass.getpass", return_value="wrong_pass"), \
             patch("sys.stdout", new_callable=io.StringIO) as out:
            self.cli.cmd_import([export_path])
        self.assertIn("Failed to import file", out.getvalue())

        # Import valid password into subfolder
        self.mgr.create_directory(["inbox"])
        self.cli.cmd_cd("/inbox")
        with patch("main.getpass.getpass", return_value="exp_pass"), \
             patch("sys.stdout", new_callable=io.StringIO) as out:
            self.cli.cmd_import([export_path])
        self.assertIn("Successfully imported", out.getvalue())
        self.assertEqual(self.mgr.get_value(["inbox", "value"]), "secret_item")

    def test_run_command_loop_save_exit_and_invalid_commands(self):
        inputs = iter([
            "ls --invalid",
            "get",
            "unknowncmd",
            "set k1 v1",
            "exit",
            "n",
            "save",
            "set k2 v2",
            "exit",
            "y",
        ])

        with patch.object(self.cli, "authenticate", return_value=True), \
             patch("builtins.input", side_effect=inputs), \
             patch("sys.stdout", new_callable=io.StringIO) as out:
            self.cli.run()

        output = out.getvalue()
        self.assertIn("Unknown option '--invalid'", output)
        self.assertIn("Usage: get <key_name or id>", output)
        self.assertIn("Unknown command", output)
        self.assertIn("Exit aborted", output)
        self.assertIn("Database encrypted and safely written to disk", output)
        self.assertIn("Exiting.", output)
        self.assertTrue(os.path.exists(self.vault_path))

        # Verify 'save' persisted k1 and 'exit' with 'y' skipped saving k2
        reloaded = cv.SecureBackupManager(self.vault_path, state_filepath=self.state_path)
        self.assertTrue(reloaded.load_file(self.cli.master_password))
        self.assertEqual(reloaded.get_value(["k1"]), "v1")
        self.assertIsNone(reloaded.get_value(["k2"]))

    def test_cmd_get_copy_schedules_timer_and_prints_warnings(self):
        self.mgr.set_value(["gmail"], "s3cr3t")
        fake_pyperclip = types.SimpleNamespace(copy=MagicMock(), paste=MagicMock(return_value="s3cr3t"))
        fake_timer = MagicMock()

        with patch.dict(sys.modules, {"pyperclip": fake_pyperclip}), \
             patch("main.threading.Timer", return_value=fake_timer) as mock_timer, \
             patch("sys.stdout", new_callable=io.StringIO) as out:
            self.cli.cmd_get("gmail", copy_to_clipboard=True)

        output = out.getvalue()
        fake_pyperclip.copy.assert_called_once_with("s3cr3t")
        mock_timer.assert_called_once()
        self.assertEqual(mock_timer.call_args[0][0], self.cli.clipboard_clear_seconds)
        self.assertTrue(fake_timer.daemon)
        fake_timer.start.assert_called_once()
        self.assertIn("auto-clear in 30s", output)
        self.assertIn("clipboard history", output.lower())
        self.assertIn("sync", output.lower())

    def test_clipboard_timer_clears_only_when_unchanged(self):
        self.mgr.set_value(["gmail"], "s3cr3t")
        fake_pyperclip = types.SimpleNamespace(copy=MagicMock(), paste=MagicMock(return_value="s3cr3t"))
        created_timers = []

        def fake_timer_factory(interval, callback):
            timer = MagicMock()
            timer.callback = callback
            created_timers.append(timer)
            return timer

        with patch.dict(sys.modules, {"pyperclip": fake_pyperclip}), \
             patch("main.threading.Timer", side_effect=fake_timer_factory), \
             patch("sys.stdout", new_callable=io.StringIO):
            self.cli.cmd_get("gmail", copy_to_clipboard=True)
            # Simulate timer firing while clipboard still holds the secret
            created_timers[0].callback()

        self.assertEqual(fake_pyperclip.copy.call_args_list[-1][0][0], "")
        self.assertIsNone(self.cli._clipboard_timer)

        # Now simulate clipboard changed to another value before timer fires
        fake_pyperclip.copy.reset_mock()
        fake_pyperclip.paste.return_value = "user_copied_something_else"
        with patch.dict(sys.modules, {"pyperclip": fake_pyperclip}), \
             patch("main.threading.Timer", side_effect=fake_timer_factory), \
             patch("sys.stdout", new_callable=io.StringIO):
            self.cli.cmd_get("gmail", copy_to_clipboard=True)
            created_timers[1].callback()

        fake_pyperclip.copy.assert_called_once_with("s3cr3t")

    def test_clipboard_timer_cancels_previous_and_handles_errors(self):
        self.mgr.set_value(["k1"], "v1")
        self.mgr.set_value(["k2"], "v2")
        fake_pyperclip = types.SimpleNamespace(copy=MagicMock(), paste=MagicMock(side_effect=RuntimeError("no clipboard")))
        created_timers = []

        def fake_timer_factory(interval, callback):
            timer = MagicMock()
            timer.callback = callback
            created_timers.append(timer)
            return timer

        with patch.dict(sys.modules, {"pyperclip": fake_pyperclip}), \
             patch("main.threading.Timer", side_effect=fake_timer_factory), \
             patch("sys.stdout", new_callable=io.StringIO):
            self.cli.cmd_get("k1", copy_to_clipboard=True)
            first_timer = created_timers[0]
            self.cli.cmd_get("k2", copy_to_clipboard=True)
            second_timer = created_timers[1]

            first_timer.cancel.assert_called_once()
            # Callback should swallow pyperclip exceptions gracefully
            second_timer.callback()

        self.assertIsNone(self.cli._clipboard_timer)

    def test_run_exit_cancels_active_clipboard_timer(self):
        fake_timer = MagicMock()
        self.cli._clipboard_timer = fake_timer

        with patch.object(self.cli, "authenticate", return_value=True), \
             patch("builtins.input", side_effect=KeyboardInterrupt), \
             patch("sys.stdout", new_callable=io.StringIO):
            self.cli.run()

        fake_timer.cancel.assert_called_once()
        self.assertIsNone(self.cli._clipboard_timer)


class TestRollbackAndMultiDeviceVersioning(unittest.TestCase):
    """Tests for Step 4: _vault_meta, external state/manifest, rollback & split-brain detection."""

    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.vault_path = os.path.join(self.tmpdir.name, "vault.crp")
        self.state_path = os.path.join(self.tmpdir.name, "state.json")
        self.password = "Step4Master!123"

    def tearDown(self):
        self.tmpdir.cleanup()

    @staticmethod
    def _sha256_file(filepath: str) -> str:
        with open(filepath, "rb") as f:
            return hashlib.sha256(f.read()).hexdigest()

    def test_vault_meta_initialization_monotonic_increment_and_filtering(self):
        mgr = cv.SecureBackupManager(self.vault_path, state_filepath=self.state_path)
        cli = cv.SecureBackupCLI(mgr)

        # Save an otherwise-empty vault: initializes _vault_meta at version 1
        mgr.save_file(self.password)
        meta1 = mgr.data[cv.VAULT_META_KEY]
        parsed_uuid = uuid.UUID(meta1["vault_id"])
        self.assertEqual(parsed_uuid.version, 4)
        self.assertEqual(meta1["version"], 1)
        ts1 = datetime.datetime.fromisoformat(meta1["updated_at"])
        self.assertEqual(ts1.utcoffset(), datetime.timedelta(0))

        # Empty root containing only _vault_meta must render as empty everywhere
        self.assertEqual(cli._get_sorted_keys(mgr.data), [])
        with patch("sys.stdout", new_callable=io.StringIO) as out:
            cli.cmd_ls()
            cli.cmd_ls(tree_mode=True)
        self.assertEqual(out.getvalue().count("(empty directory)"), 2)
        with patch("sys.stdout", new_callable=io.StringIO) as out:
            cli._print_tree(mgr.data)
        self.assertIn("(empty)", out.getvalue())
        self.assertEqual(mgr.search("_vault_meta"), [])
        self.assertEqual(mgr.search(meta1["vault_id"]), [])
        empty_stats = mgr.get_stats()
        self.assertEqual(empty_stats["total_dirs"], 0)
        self.assertEqual(empty_stats["total_keys"], 0)
        self.assertEqual(empty_stats["max_depth"], 0)

        # Add user entries and verify monotonic version increments across saves
        mgr.create_directory(["work"])
        mgr.set_value(["work", "api_token"], "tok_secret")
        mgr.set_value(["note"], "hello")
        mgr.save_file(self.password)
        self.assertEqual(mgr.data[cv.VAULT_META_KEY]["vault_id"], meta1["vault_id"])
        self.assertEqual(mgr.data[cv.VAULT_META_KEY]["version"], 2)

        mgr.set_value(["note"], "hello2")
        mgr.save_file(self.password)
        self.assertEqual(mgr.data[cv.VAULT_META_KEY]["version"], 3)

        # Filtering checks with populated data
        self.assertEqual(cli._get_sorted_keys(mgr.data), ["work", "note"])
        with patch("sys.stdout", new_callable=io.StringIO) as out:
            cli.cmd_ls()
            cli.cmd_ls(tree_mode=True)
        ls_out = out.getvalue()
        self.assertNotIn("_vault_meta", ls_out)
        self.assertNotIn(meta1["vault_id"], ls_out)
        self.assertEqual(mgr.search("_vault_meta"), [])
        self.assertEqual(mgr.search(meta1["vault_id"]), [])
        stats = mgr.get_stats()
        self.assertEqual(stats["total_dirs"], 1)
        self.assertEqual(stats["total_keys"], 2)
        self.assertEqual(stats["max_depth"], 1)

        # export_branch strips _vault_meta on root export and blocks direct _vault_meta export
        self.assertFalse(mgr.export_branch([cv.VAULT_META_KEY], "exp_pw", os.path.join(self.tmpdir.name, "bad.crp")))
        root_exp = os.path.join(self.tmpdir.name, "root_exp.crp")
        self.assertTrue(mgr.export_branch([], "exp_pw", root_exp))
        exp_loader = cv.SecureBackupManager(root_exp, state_filepath=self.state_path)
        self.assertTrue(exp_loader.load_file("exp_pw", track_state=False))
        self.assertNotIn(cv.VAULT_META_KEY, exp_loader.data)
        self.assertEqual(exp_loader.get_value(["work", "api_token"]), "tok_secret")

        # import_branch strips _vault_meta from imported full vault and rejects _vault_meta destination
        self.assertFalse(mgr.import_branch(self.vault_path, self.password, [cv.VAULT_META_KEY]))
        dst = cv.SecureBackupManager(os.path.join(self.tmpdir.name, "dst.crp"), state_filepath=self.state_path)
        dst.set_value(["existing"], "keep")
        dst.save_file(self.password)
        dst_meta_before = dict(dst.data[cv.VAULT_META_KEY])
        self.assertTrue(dst.import_branch(self.vault_path, self.password, []))
        self.assertEqual(dst.data[cv.VAULT_META_KEY], dst_meta_before)
        self.assertEqual(dst.get_value(["work", "api_token"]), "tok_secret")

    def test_reserved_vault_meta_root_cli_and_manager_guards(self):
        mgr = cv.SecureBackupManager(self.vault_path, state_filepath=self.state_path)
        mgr.create_directory(["sub"])
        mgr.set_value(["sub", "inner"], "v")
        mgr.set_value(["k1"], "v1")
        mgr.save_file(self.password)
        original_meta = dict(mgr.data[cv.VAULT_META_KEY])
        cli = cv.SecureBackupCLI(mgr)

        # Direct manager guards
        mgr.set_value([cv.VAULT_META_KEY], "hacked")
        mgr.create_directory([cv.VAULT_META_KEY])
        self.assertIsNone(mgr.get_value([cv.VAULT_META_KEY]))
        self.assertFalse(mgr.remove_value([cv.VAULT_META_KEY]))
        self.assertFalse(mgr.rename_value([], cv.VAULT_META_KEY, "other"))
        self.assertFalse(mgr.rename_value([], "k1", cv.VAULT_META_KEY))
        self.assertEqual(mgr.data[cv.VAULT_META_KEY], original_meta)

        # CLI guards at root
        exp_path = os.path.join(self.tmpdir.name, "blocked_exp.crp")
        with patch("sys.stdout", new_callable=io.StringIO):
            cli.cmd_cd(cv.VAULT_META_KEY)
            self.assertEqual(cli.current_path, [])
            cli.cmd_cd("/" + cv.VAULT_META_KEY)
            self.assertEqual(cli.current_path, [])
            cli.cmd_cd("sub/../" + cv.VAULT_META_KEY)
            self.assertEqual(cli.current_path, [])

            cli.cmd_get(cv.VAULT_META_KEY, reveal=True)
            cli.cmd_info(cv.VAULT_META_KEY)
            cli.cmd_set(cv.VAULT_META_KEY, "bad")
            cli.cmd_mkdir(cv.VAULT_META_KEY)
            cli.cmd_rename(cv.VAULT_META_KEY, "other")
            cli.cmd_rename("k1", cv.VAULT_META_KEY)
            cli.cmd_copy(cv.VAULT_META_KEY)
            self.assertIsNone(cli.clipboard)
            cli.cmd_cut(cv.VAULT_META_KEY)
            self.assertIsNone(cli.clipboard)
            cli.cmd_rm(cv.VAULT_META_KEY)
            cli.cmd_export([cv.VAULT_META_KEY, exp_path])

            # Paste from subdir with _vault_meta name or explicit new_name="_vault_meta" at root
            cli.cmd_cd("/sub")
            cli.cmd_copy("inner")
            cli.cmd_cd("/")
            cli.cmd_paste(cv.VAULT_META_KEY)

        self.assertFalse(os.path.exists(exp_path))
        self.assertEqual(mgr.data[cv.VAULT_META_KEY], original_meta)
        self.assertIn("k1", mgr.data)

    def test_legacy_v1_and_pre_step4_v2_migration_initializes_meta_manifest_state(self):
        legacy_payload = {
            "account": {
                "_meta": {"created_at": "2024-01-01T00:00:00", "updated_at": "2024-01-01T00:00:00"},
                "value": "legacy_pw",
            }
        }
        builders = [
            ("legacy_v1", _build_legacy_v1_payload),
            ("pre_step4_v2", _build_pre_step4_v2_payload),
        ]

        for label, builder in builders:
            with self.subTest(format=label):
                vpath = os.path.join(self.tmpdir.name, f"{label}.crp")
                spath = os.path.join(self.tmpdir.name, f"{label}_state.json")
                raw_bytes = builder(legacy_payload, self.password)
                with open(vpath, "wb") as f:
                    f.write(raw_bytes)

                mgr = cv.SecureBackupManager(vpath, state_filepath=spath)
                with patch("sys.stdout", new_callable=io.StringIO):
                    self.assertTrue(mgr.load_file(self.password))
                self.assertEqual(mgr._extract_vault_meta(mgr.data), (None, 0))
                self.assertEqual(mgr.get_value(["account"]), "legacy_pw")

                mgr.save_file(self.password)
                self.assertTrue(os.path.exists(vpath + ".bak"))
                with open(vpath + ".bak", "rb") as f:
                    self.assertEqual(f.read(), raw_bytes)

                meta = mgr.data[cv.VAULT_META_KEY]
                self.assertEqual(uuid.UUID(meta["vault_id"]).version, 4)
                self.assertEqual(meta["version"], 1)

                manifest_path = vpath + ".manifest.json"
                self.assertTrue(os.path.exists(manifest_path))
                self.assertTrue(os.path.exists(spath))
                with open(manifest_path, "r", encoding="utf-8") as f:
                    manifest = json.load(f)
                self.assertEqual(manifest["vault_id"], meta["vault_id"])
                self.assertEqual(manifest["version"], 1)
                self.assertEqual(manifest["vault_sha256"], self._sha256_file(vpath))

                # Swapping the upgraded vault back to the legacy payload triggers RollbackDetectedError
                with open(vpath, "wb") as f:
                    f.write(raw_bytes)
                downgrade_mgr = cv.SecureBackupManager(vpath, state_filepath=spath)
                with self.assertRaises(cv.RollbackDetectedError) as ctx:
                    downgrade_mgr.load_file(self.password)
                self.assertEqual(ctx.exception.reason, "rollback")
                self.assertEqual(ctx.exception.loaded_version, 0)

    def test_manifest_and_state_atomic_writes_no_secret_leakage_and_multi_vault(self):
        vault_a = os.path.join(self.tmpdir.name, "vault_a.crp")
        vault_b = os.path.join(self.tmpdir.name, "vault_b.crp")

        mgr_a = cv.SecureBackupManager(vault_a, state_filepath=self.state_path)
        mgr_a.set_value(["SecretServiceName"], "SuperSecretPassword!999")
        mgr_a.save_file(self.password)
        vid_a = mgr_a.data[cv.VAULT_META_KEY]["vault_id"]

        mgr_b = cv.SecureBackupManager(vault_b, state_filepath=self.state_path)
        mgr_b.set_value(["AnotherEntry"], "AnotherSecret!888")
        mgr_b.save_file(self.password)
        vid_b = mgr_b.data[cv.VAULT_META_KEY]["vault_id"]
        self.assertNotEqual(vid_a, vid_b)

        # Verify no secrets, keys, or entry names appear in manifest or state.json
        for json_path in (vault_a + ".manifest.json", vault_b + ".manifest.json", self.state_path):
            with open(json_path, "r", encoding="utf-8") as f:
                raw_json = f.read()
            for forbidden in ("SecretServiceName", "SuperSecretPassword!999", "AnotherEntry", "AnotherSecret!888"):
                self.assertNotIn(forbidden, raw_json)

        with open(self.state_path, "r", encoding="utf-8") as f:
            state_data = json.load(f)
        self.assertIn(vid_a, state_data)
        self.assertIn(vid_b, state_data)
        self.assertEqual(set(state_data[vid_a].keys()), {"last_version", "last_sha256", "updated_at"})

        # Failed .crp validation does NOT update manifest or state and restores _vault_meta
        with open(vault_a + ".manifest.json", "rb") as f:
            manifest_before = f.read()
        with open(self.state_path, "rb") as f:
            state_before = f.read()
        meta_before = dict(mgr_a.data[cv.VAULT_META_KEY])

        mgr_a.set_value(["new_k"], "new_v")
        with patch.object(mgr_a, "_validate_v2_file", side_effect=ValueError("bad")):
            with self.assertRaises(ValueError):
                mgr_a.save_file(self.password)
        self.assertEqual(mgr_a.data[cv.VAULT_META_KEY], meta_before)
        with open(vault_a + ".manifest.json", "rb") as f:
            self.assertEqual(f.read(), manifest_before)
        with open(self.state_path, "rb") as f:
            self.assertEqual(f.read(), state_before)

        # Atomic JSON write failure cleans up .tmp and preserves previous state.json
        with patch("main.os.replace", side_effect=OSError("replace failed")):
            with self.assertRaises(OSError):
                mgr_a._atomic_write_json(self.state_path, {"corrupt": True})
        with open(self.state_path, "rb") as f:
            self.assertEqual(f.read(), state_before)
        self.assertEqual([fn for fn in os.listdir(self.tmpdir.name) if fn.endswith(".tmp")], [])

        # Corrupt/non-dict state.json and manifest.json are handled gracefully
        with open(self.state_path, "w", encoding="utf-8") as f:
            f.write("{broken json")
        with open(vault_a + ".manifest.json", "w", encoding="utf-8") as f:
            f.write("[]")
        corrupt_loader = cv.SecureBackupManager(vault_a, state_filepath=self.state_path)
        self.assertTrue(corrupt_loader.load_file(self.password))

        # Explicit non-default state_filepath raises PermissionError instead of swallowing
        self.assertFalse(mgr_a._is_default_state_path)
        with patch.object(mgr_a, "_atomic_write_json", side_effect=PermissionError("denied")):
            with self.assertRaises(PermissionError):
                mgr_a._update_local_state(vid_a, 99, "abc", "2026-01-01T00:00:00+00:00")

    def test_rollback_split_brain_vault_id_mismatch_and_recovery(self):
        mgr = cv.SecureBackupManager(self.vault_path, state_filepath=self.state_path)
        mgr.set_value(["item"], "v1_val")
        mgr.save_file(self.password)
        v1_vault = os.path.join(self.tmpdir.name, "v1.crp")
        v1_manifest = os.path.join(self.tmpdir.name, "v1.manifest.json")
        shutil.copy2(self.vault_path, v1_vault)
        shutil.copy2(self.vault_path + ".manifest.json", v1_manifest)

        mgr.set_value(["item"], "v2_val")
        mgr.save_file(self.password)
        v2_vault = os.path.join(self.tmpdir.name, "v2.crp")
        v2_manifest = os.path.join(self.tmpdir.name, "v2.manifest.json")
        shutil.copy2(self.vault_path, v2_vault)
        shutil.copy2(self.vault_path + ".manifest.json", v2_manifest)

        mgr.set_value(["item"], "v3_val")
        mgr.save_file(self.password)
        v3_manifest = os.path.join(self.tmpdir.name, "v3.manifest.json")
        shutil.copy2(self.vault_path + ".manifest.json", v3_manifest)

        # 1. Rollback via local state EVEN when sidecar manifest is also rolled back to v1
        shutil.copy2(v1_vault, self.vault_path)
        shutil.copy2(v1_manifest, self.vault_path + ".manifest.json")
        loader = cv.SecureBackupManager(self.vault_path, state_filepath=self.state_path)
        loader.data = {"stale": "should_be_cleared"}
        loader.has_unsaved_changes = True
        with self.assertRaises(cv.RollbackDetectedError) as ctx:
            loader.load_file(self.password)
        self.assertEqual(ctx.exception.reason, "rollback")
        self.assertEqual(ctx.exception.loaded_version, 1)
        self.assertEqual(ctx.exception.expected_version, 3)
        self.assertEqual(loader.data, {})
        self.assertFalse(loader.has_unsaved_changes)

        # Wrong password on rolled-back vault returns False (must NOT raise RollbackDetectedError)
        self.assertFalse(loader.load_file("WrongPassword!"))

        # 2. Rollback via sidecar manifest on a fresh machine (empty state.json)
        fresh_state = os.path.join(self.tmpdir.name, "fresh_state.json")
        shutil.copy2(v3_manifest, self.vault_path + ".manifest.json")
        fresh_loader = cv.SecureBackupManager(self.vault_path, state_filepath=fresh_state)
        with self.assertRaises(cv.RollbackDetectedError) as ctx:
            fresh_loader.load_file(self.password)
        self.assertEqual(ctx.exception.reason, "rollback")
        self.assertEqual(ctx.exception.manifest_version, 3)
        self.assertIsNone(ctx.exception.local_version)

        # 3. Split-brain conflict: same version (v2), different SHA-256
        # Create an alternate v2 from v1 on a separate state file
        alt_dir = os.path.join(self.tmpdir.name, "alt")
        os.makedirs(alt_dir)
        alt_vault = os.path.join(alt_dir, "vault.crp")
        alt_state = os.path.join(alt_dir, "state.json")
        shutil.copy2(v1_vault, alt_vault)
        alt_mgr = cv.SecureBackupManager(alt_vault, state_filepath=alt_state)
        self.assertTrue(alt_mgr.load_file(self.password))
        alt_mgr.set_value(["item"], "v2_forked")
        alt_mgr.save_file(self.password)  # version 2, different SHA-256

        # Test split-brain against local state (device B has v2 in state_b, sees alt v2)
        state_b = os.path.join(self.tmpdir.name, "state_b.json")
        shutil.copy2(v2_vault, self.vault_path)
        shutil.copy2(v2_manifest, self.vault_path + ".manifest.json")
        dev_b = cv.SecureBackupManager(self.vault_path, state_filepath=state_b)
        self.assertTrue(dev_b.load_file(self.password))
        shutil.copy2(alt_vault, self.vault_path)
        shutil.copy2(alt_vault + ".manifest.json", self.vault_path + ".manifest.json")
        with self.assertRaises(cv.RollbackDetectedError) as ctx:
            dev_b.load_file(self.password)
        self.assertEqual(ctx.exception.reason, "split_brain")
        self.assertEqual(ctx.exception.loaded_version, 2)

        # Test split-brain against sidecar manifest on fresh machine
        shutil.copy2(v2_manifest, self.vault_path + ".manifest.json")
        fresh_split = cv.SecureBackupManager(self.vault_path, state_filepath=os.path.join(self.tmpdir.name, "fresh2.json"))
        with self.assertRaises(cv.RollbackDetectedError) as ctx:
            fresh_split.load_file(self.password)
        self.assertEqual(ctx.exception.reason, "split_brain")

        # 4. vault_id mismatch between .crp and .manifest.json
        other_vault = os.path.join(self.tmpdir.name, "other.crp")
        other_mgr = cv.SecureBackupManager(other_vault, state_filepath=self.state_path)
        other_mgr.set_value(["x"], "y")
        other_mgr.save_file(self.password)
        shutil.copy2(other_vault + ".manifest.json", self.vault_path + ".manifest.json")
        shutil.copy2(v2_vault, self.vault_path)
        with self.assertRaises(cv.RollbackDetectedError) as ctx:
            fresh_split.load_file(self.password)
        self.assertEqual(ctx.exception.reason, "vault_id_mismatch")

        # 5. allow_rollback=True recovery preserves local_last_version=3 and next save advances to v4
        shutil.copy2(v1_vault, self.vault_path)
        shutil.copy2(v1_manifest, self.vault_path + ".manifest.json")
        recover_mgr = cv.SecureBackupManager(self.vault_path, state_filepath=self.state_path)
        self.assertTrue(recover_mgr.load_file(self.password, allow_rollback=True))
        self.assertEqual(recover_mgr.get_value(["item"]), "v1_val")

        vid = recover_mgr.data[cv.VAULT_META_KEY]["vault_id"]
        with open(self.state_path, "r", encoding="utf-8") as f:
            state_after_recover = json.load(f)
        self.assertEqual(state_after_recover[vid]["last_version"], 3)

        recover_mgr.set_value(["item"], "recovered_v4")
        recover_mgr.save_file(self.password)
        self.assertEqual(recover_mgr.data[cv.VAULT_META_KEY]["version"], 4)
        with open(self.state_path, "r", encoding="utf-8") as f:
            state_after_save = json.load(f)
        self.assertEqual(state_after_save[vid]["last_version"], 4)

    def test_multi_device_clean_sync(self):
        state_a = os.path.join(self.tmpdir.name, "device_a_state.json")
        state_b = os.path.join(self.tmpdir.name, "device_b_state.json")

        # Device A creates vault v1
        dev_a = cv.SecureBackupManager(self.vault_path, state_filepath=state_a)
        dev_a.set_value(["email"], "a@example.com")
        dev_a.save_file(self.password)

        # Device B loads v1, updates to v2, and saves (updating shared .crp and .manifest.json)
        dev_b = cv.SecureBackupManager(self.vault_path, state_filepath=state_b)
        self.assertTrue(dev_b.load_file(self.password))
        dev_b.set_value(["email"], "b@example.com")
        dev_b.save_file(self.password)
        self.assertEqual(dev_b.data[cv.VAULT_META_KEY]["version"], 2)

        # Device A reloads synced v2 cleanly without RollbackDetectedError
        self.assertTrue(dev_a.load_file(self.password))
        self.assertEqual(dev_a.get_value(["email"]), "b@example.com")
        vid = dev_a.data[cv.VAULT_META_KEY]["vault_id"]
        with open(state_a, "r", encoding="utf-8") as f:
            self.assertEqual(json.load(f)[vid]["last_version"], 2)

    def test_cli_authenticate_rollback_accept_and_reject(self):
        mgr = cv.SecureBackupManager(self.vault_path, state_filepath=self.state_path)
        cli = cv.SecureBackupCLI(mgr)
        err = cv.RollbackDetectedError(
            "Rollback detected: loaded vault version 1 is older than expected version 3.",
            reason="rollback",
            vault_id="1234-uuid",
            loaded_version=1,
            expected_version=3,
            local_version=3,
            manifest_version=2,
        )

        # User accepts override
        with patch.object(mgr, "load_file", side_effect=[err, True]) as mock_load, \
             patch("main.getpass.getpass", return_value=self.password), \
             patch("builtins.input", return_value="y"), \
             patch("main.time.sleep"), \
             patch("sys.stdout", new_callable=io.StringIO) as out:
            result = cli.authenticate()

        self.assertTrue(result)
        self.assertEqual(cli.master_password, self.password)
        self.assertEqual(mock_load.call_count, 2)
        self.assertEqual(mock_load.call_args_list[1].kwargs, {"allow_rollback": True})
        output = out.getvalue()
        self.assertIn("ROLLBACK / CONFLICT DETECTED", output)
        self.assertIn("1234-uuid", output)
        self.assertIn("Loaded Version: 1", output)
        self.assertIn("Expected Version: 3", output)

        # User rejects override: aborts immediately without burning login attempts/backoff
        cli_reject = cv.SecureBackupCLI(mgr)
        with patch.object(mgr, "load_file", side_effect=err) as mock_load, \
             patch("main.getpass.getpass", return_value=self.password) as mock_getpass, \
             patch("builtins.input", return_value="n"), \
             patch("main.time.sleep") as mock_sleep, \
             patch("sys.stdout", new_callable=io.StringIO) as out:
            result = cli_reject.authenticate()

        self.assertFalse(result)
        self.assertEqual(cli_reject.master_password, "")
        mock_load.assert_called_once_with(self.password)
        mock_getpass.assert_called_once()
        # Only constant-time floor sleep (< 0.5s) may run, never exponential backoff (>= 1s)
        for call in mock_sleep.call_args_list:
            self.assertLess(call.args[0], 1)
        self.assertIn("Load aborted", out.getvalue())

    def test_cmd_passwd_fresh_vault_id_and_no_false_rollback(self):
        mgr = cv.SecureBackupManager(self.vault_path, state_filepath=self.state_path)
        mgr.set_value(["account"], "secret_pw")
        mgr.save_file(self.password)
        mgr.set_value(["account"], "secret_pw_v2")
        mgr.save_file(self.password)
        orig_vid = mgr.data[cv.VAULT_META_KEY]["vault_id"]

        cli = cv.SecureBackupCLI(mgr)
        cli.master_password = self.password
        new_vault = os.path.join(self.tmpdir.name, "rotated.crp")

        with patch("main.getpass.getpass", side_effect=[self.password, "NewPass!456", "NewPass!456"]), \
             patch("sys.stdout", new_callable=io.StringIO) as out:
            cli.cmd_passwd(new_vault)
        self.assertIn("Successfully migrated", out.getvalue())

        # Original manager session remains at orig_vid v2
        self.assertEqual(mgr.data[cv.VAULT_META_KEY]["vault_id"], orig_vid)
        self.assertEqual(mgr.data[cv.VAULT_META_KEY]["version"], 2)

        # Migrated vault gets a fresh vault_id and version 1
        migrated = cv.SecureBackupManager(new_vault, state_filepath=self.state_path)
        self.assertTrue(migrated.load_file("NewPass!456"))
        new_vid = migrated.data[cv.VAULT_META_KEY]["vault_id"]
        self.assertNotEqual(new_vid, orig_vid)
        self.assertEqual(uuid.UUID(new_vid).version, 4)
        self.assertEqual(migrated.data[cv.VAULT_META_KEY]["version"], 1)
        self.assertEqual(migrated.get_value(["account"]), "secret_pw_v2")

        # Original vault still loads cleanly without any false rollback error
        orig_reloaded = cv.SecureBackupManager(self.vault_path, state_filepath=self.state_path)
        self.assertTrue(orig_reloaded.load_file(self.password))
        self.assertEqual(orig_reloaded.data[cv.VAULT_META_KEY]["version"], 2)


if __name__ == "__main__":
    unittest.main()

