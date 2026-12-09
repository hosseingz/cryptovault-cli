import base64
import datetime
import io
import json
import os
import string
import sys
import tempfile
import types
import unittest
from unittest.mock import MagicMock, patch

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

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


class TestSecureBackupManagerCryptoAndPersistence(unittest.TestCase):
    """Tests for V2 Scrypt encryption, V1 migration, atomic save, .bak, and export/import."""

    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.vault_path = os.path.join(self.tmpdir.name, "vault.crp")
        self.password = "MasterPass!123"

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_v2_create_save_load_roundtrip(self):
        mgr = cv.SecureBackupManager(self.vault_path)
        mgr.create_directory(["work"])
        mgr.set_value(["work", "email"], "user@example.com")
        mgr.set_value(["pin"], "4321")

        mgr.save_file(self.password)
        self.assertFalse(mgr.has_unsaved_changes)
        self.assertTrue(os.path.exists(self.vault_path))

        with open(self.vault_path, "rb") as f:
            raw = f.read()
        self.assertTrue(raw.startswith(b"CRP2"))

        loader = cv.SecureBackupManager(self.vault_path)
        self.assertTrue(loader.load_file(self.password))
        self.assertFalse(loader.has_unsaved_changes)
        self.assertEqual(loader.get_value(["work", "email"]), "user@example.com")
        self.assertEqual(loader.get_value(["pin"]), "4321")

    def test_load_file_edge_cases_and_wrong_password(self):
        # Non-existent file initializes empty data and returns True
        missing_mgr = cv.SecureBackupManager(self.vault_path)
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
        mgr = cv.SecureBackupManager(self.vault_path)
        mgr.set_value(["secret"], "value")
        mgr.save_file(self.password)

        bad_loader = cv.SecureBackupManager(self.vault_path)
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

        mgr = cv.SecureBackupManager(self.vault_path)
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
        reloaded = cv.SecureBackupManager(self.vault_path)
        self.assertTrue(reloaded.load_file(self.password))
        self.assertEqual(reloaded.get_value(["legacy_key"]), "old_secret")

    def test_overwrite_existing_vault_creates_bak_with_previous_version(self):
        mgr = cv.SecureBackupManager(self.vault_path)
        mgr.set_value(["k1"], "v1")
        mgr.save_file(self.password)
        self.assertFalse(os.path.exists(self.vault_path + ".bak"))

        with open(self.vault_path, "rb") as f:
            first_bytes = f.read()

        mgr.set_value(["k1"], "v2")
        mgr.save_file(self.password, create_backup=True)

        with open(self.vault_path + ".bak", "rb") as f:
            self.assertEqual(f.read(), first_bytes)

        loader = cv.SecureBackupManager(self.vault_path)
        self.assertTrue(loader.load_file(self.password))
        self.assertEqual(loader.get_value(["k1"]), "v2")

    def test_atomic_save_failure_in_validate_preserves_original_and_cleans_tmp(self):
        mgr = cv.SecureBackupManager(self.vault_path)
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
        mgr = cv.SecureBackupManager(self.vault_path)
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
        mgr = cv.SecureBackupManager(self.vault_path)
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
        src = cv.SecureBackupManager(self.vault_path)
        src.create_directory(["finance", "bank"])
        src.set_value(["finance", "bank", "pin"], "9999")
        src.set_value(["root_note"], "hello")

        nested_export = os.path.join(self.tmpdir.name, "nested.crp")
        root_export = os.path.join(self.tmpdir.name, "root.crp")

        self.assertTrue(src.export_branch(["finance"], "exp_pwd", nested_export))
        self.assertTrue(src.export_branch(["root_note"], "exp_pwd", root_export))

        dst = cv.SecureBackupManager(os.path.join(self.tmpdir.name, "dst.crp"))
        # Import nested branch into a nested destination
        self.assertTrue(dst.import_branch(nested_export, "exp_pwd", ["imported"]))
        self.assertTrue(dst.has_unsaved_changes)
        self.assertEqual(dst.get_value(["imported", "bank", "pin"]), "9999")

        # Import into root
        dst_root = cv.SecureBackupManager(os.path.join(self.tmpdir.name, "dst_root.crp"))
        self.assertTrue(dst_root.import_branch(nested_export, "exp_pwd", []))
        self.assertEqual(dst_root.get_value(["bank", "pin"]), "9999")

        # Import single wrapped value into a key path
        self.assertTrue(dst_root.import_branch(root_export, "exp_pwd", ["copied_note"]))
        self.assertEqual(dst_root.get_value(["copied_note"]), "hello")

    def test_export_and_import_branch_failures_and_cleanup(self):
        mgr = cv.SecureBackupManager(self.vault_path)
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
        target = cv.SecureBackupManager(os.path.join(self.tmpdir.name, "target.crp"))
        self.assertFalse(target.import_branch(good_export, "wrong_pwd", []))
        self.assertEqual(target.data, {})


class TestSecureBackupManagerDataTree(unittest.TestCase):
    """Tests for data tree operations, metadata, search, and stats."""

    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.mgr = cv.SecureBackupManager(os.path.join(self.tmpdir.name, "vault.crp"))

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
        self.mgr = cv.SecureBackupManager(self.vault_path)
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

        migrated_mgr = cv.SecureBackupManager(new_vault + ".crp")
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
        reloaded = cv.SecureBackupManager(self.vault_path)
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


if __name__ == "__main__":
    unittest.main()

