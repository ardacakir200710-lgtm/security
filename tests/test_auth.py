import os
import sqlite3
import tempfile
import unittest
from pathlib import Path

from web.auth import AuthStore


class AuthStoreTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.db_path = Path(self.directory.name) / "auth.sqlite3"
        self.secret_path = Path(self.directory.name) / ".auth-secret"
        self.store = AuthStore(self.db_path, self.secret_path)
        self.addCleanup(self.store.close)

    def test_hashes_username_and_password_and_issues_revocable_sessions(self):
        username = "operator"
        password = "a-long-test-password"
        self.store.add_user(username, password)

        connection = sqlite3.connect(self.db_path)
        try:
            row, = connection.execute(
                "SELECT username_hash, password_salt, password_hash FROM auth_users",
            )
        finally:
            connection.close()
        self.assertNotIn(username.encode(), row[0])
        self.assertNotIn(password.encode(), row[2])
        self.assertEqual(self.store.authenticate("OPERATOR", password, "127.0.0.1")[1], False)
        token, _ = self.store.authenticate("operator", password, "127.0.0.2")
        self.assertTrue(self.store.verify_session(token))
        self.store.logout(token)
        self.assertFalse(self.store.verify_session(token))

    def test_password_change_revokes_existing_sessions(self):
        self.store.add_user("operator", "a-long-test-password")
        token, _ = self.store.authenticate(
            "operator", "a-long-test-password", "127.0.0.1",
        )
        self.store.change_password("operator", "another-long-password")

        self.assertFalse(self.store.verify_session(token))
        self.assertIsNone(self.store.authenticate(
            "operator", "a-long-test-password", "127.0.0.1",
        )[0])
        new_token, _ = self.store.authenticate(
            "operator", "another-long-password", "127.0.0.1",
        )
        self.assertTrue(self.store.verify_session(new_token))

    def test_expired_session_is_rejected(self):
        self.store.add_user("operator", "a-long-test-password")
        token, _ = self.store.authenticate(
            "operator", "a-long-test-password", "127.0.0.1",
        )
        connection = sqlite3.connect(self.db_path)
        try:
            connection.execute(
                "UPDATE auth_sessions SET expires_at = 0",
            )
            connection.commit()
        finally:
            connection.close()

        self.assertFalse(self.store.verify_session(token))

    def test_failure_limit_blocks_attempts_per_address(self):
        self.store.add_user("operator", "a-long-test-password")
        for _ in range(4):
            token, blocked = self.store.authenticate(
                "operator", "wrong-password", "192.0.2.1",
            )
            self.assertIsNone(token)
            self.assertFalse(blocked)

        token, blocked = self.store.authenticate(
            "operator", "wrong-password", "192.0.2.1",
        )
        self.assertIsNone(token)
        self.assertTrue(blocked)
        token, blocked = self.store.authenticate(
            "operator", "a-long-test-password", "192.0.2.1",
        )
        self.assertIsNone(token)
        self.assertTrue(blocked)

    def test_user_removal_revokes_sessions_and_file_permissions_are_private(self):
        self.store.add_user("operator", "a-long-test-password")
        token, _ = self.store.authenticate(
            "operator", "a-long-test-password", "127.0.0.1",
        )
        self.store.remove_user("operator")

        self.assertFalse(self.store.verify_session(token))
        self.assertIsNone(self.store.authenticate(
            "operator", "a-long-test-password", "127.0.0.1",
        )[0])
        if os.name == "posix":
            self.assertEqual(self.db_path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(self.secret_path.stat().st_mode & 0o777, 0o600)


if __name__ == "__main__":
    unittest.main()
