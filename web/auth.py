"""SQLite-backed local users and opaque, expiring web sessions."""

import argparse
import getpass
import hashlib
import hmac
import os
import re
import secrets
import sqlite3
import sys
import threading
import time
import unicodedata
from pathlib import Path

SESSION_COOKIE_NAME = "sentinel_session"
SESSION_TTL_SECONDS = 8 * 60 * 60
PASSWORD_MIN_LENGTH = 12
PASSWORD_MAX_LENGTH = 1024
PASSWORD_SCRYPT_N = 1 << 15
PASSWORD_SCRYPT_R = 8
PASSWORD_SCRYPT_P = 1
PASSWORD_SCRYPT_MAXMEM = 64 * 1024 * 1024
LOGIN_WINDOW_SECONDS = 15 * 60
LOGIN_MAX_FAILURES = 5
USERNAME_PATTERN = re.compile(r"[a-z0-9][a-z0-9._-]{2,63}\Z")


def _normalized_username(username):
    if not isinstance(username, str):
        return None
    normalized = unicodedata.normalize("NFKC", username).strip().casefold()
    if not USERNAME_PATTERN.fullmatch(normalized):
        return None
    return normalized


def _password_digest(password, salt):
    return hashlib.scrypt(
        password,
        salt=salt,
        n=PASSWORD_SCRYPT_N,
        r=PASSWORD_SCRYPT_R,
        p=PASSWORD_SCRYPT_P,
        maxmem=PASSWORD_SCRYPT_MAXMEM,
        dklen=32,
    )


def _load_or_create_secret(path):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_symlink():
        raise RuntimeError(f"Auth secret file cannot be a symbolic link: {path}")
    try:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        if path.is_symlink():
            raise RuntimeError(f"Auth secret file cannot be a symbolic link: {path}")
        for _ in range(50):
            secret = path.read_bytes()
            if secret:
                break
            time.sleep(0.02)
        else:
            raise RuntimeError(f"Auth secret file is empty: {path}")
    else:
        secret = secrets.token_bytes(32)
        with os.fdopen(descriptor, "wb") as secret_file:
            secret_file.write(secret)
            secret_file.flush()
            os.fsync(secret_file.fileno())
    if len(secret) != 32:
        raise RuntimeError(f"Auth secret file has an invalid length: {path}")
    if os.name == "posix":
        os.chmod(path, 0o600)
    return secret


class AuthStore:
    def __init__(self, db_path, secret_path):
        self._lock = threading.RLock()
        self._secret = _load_or_create_secret(secret_path)
        self._db_path = Path(db_path)
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        if self._db_path.is_symlink():
            raise RuntimeError(f"Auth database cannot be a symbolic link: {self._db_path}")
        self._db = sqlite3.connect(self._db_path, check_same_thread=False)
        if os.name == "posix":
            os.chmod(self._db_path, 0o600)
        self._db.execute("PRAGMA foreign_keys = ON")
        self._db.execute("PRAGMA busy_timeout = 5000")
        self._initialize_database()
        self._dummy_salt = b"sentinel-dummy-salt"
        self._dummy_hash = _password_digest(b"invalid-login", self._dummy_salt)

    def _initialize_database(self):
        with self._db:
            self._db.executescript("""
                CREATE TABLE IF NOT EXISTS auth_users (
                    username_hash BLOB PRIMARY KEY,
                    password_salt BLOB NOT NULL,
                    password_hash BLOB NOT NULL,
                    created_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS auth_sessions (
                    session_hash BLOB PRIMARY KEY,
                    username_hash BLOB NOT NULL,
                    expires_at INTEGER NOT NULL,
                    FOREIGN KEY(username_hash) REFERENCES auth_users(username_hash)
                        ON DELETE CASCADE
                );
                CREATE INDEX IF NOT EXISTS auth_sessions_expiry
                    ON auth_sessions(expires_at);
                CREATE TABLE IF NOT EXISTS auth_login_limits (
                    address_hash BLOB PRIMARY KEY,
                    failures INTEGER NOT NULL,
                    window_started INTEGER NOT NULL,
                    blocked_until INTEGER NOT NULL
                );
            """)

    def close(self):
        with self._lock:
            self._db.close()

    def _username_hash(self, username):
        normalized = _normalized_username(username)
        if normalized is None:
            return None
        return hmac.digest(
            self._secret, b"username:" + normalized.encode("ascii"), "sha256",
        )

    def _address_hash(self, address):
        return hmac.digest(
            self._secret, b"address:" + str(address).encode("utf-8", errors="replace"),
            "sha256",
        )

    def add_user(self, username, password):
        username_hash = self._username_hash(username)
        if username_hash is None:
            raise ValueError("Username must be 3-64 characters: a-z, 0-9, dot, underscore or hyphen")
        if not isinstance(password, str) or not PASSWORD_MIN_LENGTH <= len(password) <= PASSWORD_MAX_LENGTH:
            raise ValueError(f"Password must be {PASSWORD_MIN_LENGTH}-{PASSWORD_MAX_LENGTH} characters")
        password_bytes = password.encode("utf-8")
        salt = secrets.token_bytes(16)
        password_hash = _password_digest(password_bytes, salt)
        with self._lock, self._db:
            try:
                self._db.execute(
                    "INSERT INTO auth_users(username_hash, password_salt, password_hash, created_at) "
                    "VALUES (?, ?, ?, ?)",
                    (username_hash, salt, password_hash, int(time.time())),
                )
            except sqlite3.IntegrityError as exc:
                raise ValueError("That username already exists") from exc

    def change_password(self, username, password):
        username_hash = self._username_hash(username)
        if username_hash is None:
            raise ValueError("Invalid username")
        if not isinstance(password, str) or not PASSWORD_MIN_LENGTH <= len(password) <= PASSWORD_MAX_LENGTH:
            raise ValueError(f"Password must be {PASSWORD_MIN_LENGTH}-{PASSWORD_MAX_LENGTH} characters")
        salt = secrets.token_bytes(16)
        password_hash = _password_digest(password.encode("utf-8"), salt)
        with self._lock, self._db:
            result = self._db.execute(
                "UPDATE auth_users SET password_salt = ?, password_hash = ? "
                "WHERE username_hash = ?",
                (salt, password_hash, username_hash),
            )
            if result.rowcount == 0:
                raise ValueError("User does not exist")
            self._db.execute(
                "DELETE FROM auth_sessions WHERE username_hash = ?",
                (username_hash,),
            )

    def remove_user(self, username):
        username_hash = self._username_hash(username)
        if username_hash is None:
            raise ValueError("Invalid username")
        with self._lock, self._db:
            self._db.execute(
                "DELETE FROM auth_sessions WHERE username_hash = ?",
                (username_hash,),
            )
            result = self._db.execute(
                "DELETE FROM auth_users WHERE username_hash = ?",
                (username_hash,),
            )
            if result.rowcount == 0:
                raise ValueError("User does not exist")

    def authenticate(self, username, password, address):
        username_hash = self._username_hash(username)
        address_hash = self._address_hash(address)
        now = int(time.time())
        with self._lock:
            row = self._db.execute(
                "SELECT failures, window_started, blocked_until "
                "FROM auth_login_limits WHERE address_hash = ?",
                (address_hash,),
            ).fetchone()
            if row and row[2] > now:
                return None, True

            user = None
            if username_hash is not None:
                user = self._db.execute(
                    "SELECT password_salt, password_hash FROM auth_users "
                    "WHERE username_hash = ?",
                    (username_hash,),
                ).fetchone()
            valid_input = (
                isinstance(password, str)
                and len(password) <= PASSWORD_MAX_LENGTH
            )
            try:
                password_bytes = password.encode("utf-8") if valid_input else b""
            except UnicodeEncodeError:
                valid_input = False
                password_bytes = b""
            salt, expected_hash = user if user else (self._dummy_salt, self._dummy_hash)
            password_hash = _password_digest(password_bytes, salt)
            valid = (
                user is not None and valid_input
                and hmac.compare_digest(password_hash, expected_hash)
            )
            if not valid:
                failures, window_started = (row[0], row[1]) if row else (0, now)
                if now - window_started >= LOGIN_WINDOW_SECONDS:
                    failures, window_started = 0, now
                failures += 1
                blocked_until = (
                    now + LOGIN_WINDOW_SECONDS
                    if failures >= LOGIN_MAX_FAILURES else 0
                )
                with self._db:
                    self._db.execute(
                        "DELETE FROM auth_login_limits WHERE window_started < ?",
                        (now - LOGIN_WINDOW_SECONDS,),
                    )
                    self._db.execute(
                        "INSERT INTO auth_login_limits(address_hash, failures, window_started, blocked_until) "
                        "VALUES (?, ?, ?, ?) ON CONFLICT(address_hash) DO UPDATE SET "
                        "failures = excluded.failures, window_started = excluded.window_started, "
                        "blocked_until = excluded.blocked_until",
                        (address_hash, failures, window_started, blocked_until),
                    )
                return None, bool(blocked_until)

            session_token = secrets.token_urlsafe(32)
            session_hash = hashlib.sha256(session_token.encode("ascii")).digest()
            expires_at = now + SESSION_TTL_SECONDS
            with self._db:
                self._db.execute(
                    "DELETE FROM auth_sessions WHERE expires_at <= ?",
                    (now,),
                )
                self._db.execute(
                    "DELETE FROM auth_login_limits WHERE window_started < ?",
                    (now - LOGIN_WINDOW_SECONDS,),
                )
                self._db.execute(
                    "INSERT INTO auth_sessions(session_hash, username_hash, expires_at) "
                    "VALUES (?, ?, ?)",
                    (session_hash, username_hash, expires_at),
                )
                self._db.execute(
                    "DELETE FROM auth_login_limits WHERE address_hash = ?",
                    (address_hash,),
                )
            return session_token, False

    def verify_session(self, token):
        if not isinstance(token, str) or not token or len(token) > 128:
            return False
        try:
            session_hash = hashlib.sha256(token.encode("ascii")).digest()
        except UnicodeEncodeError:
            return False
        now = int(time.time())
        with self._lock:
            row = self._db.execute(
                "SELECT expires_at FROM auth_sessions WHERE session_hash = ?",
                (session_hash,),
            ).fetchone()
            if row is None:
                return False
            if row[0] <= now:
                with self._db:
                    self._db.execute(
                        "DELETE FROM auth_sessions WHERE session_hash = ?",
                        (session_hash,),
                    )
                return False
            return True

    def logout(self, token):
        if not isinstance(token, str) or not token or len(token) > 128:
            return
        try:
            session_hash = hashlib.sha256(token.encode("ascii")).digest()
        except UnicodeEncodeError:
            return
        with self._lock, self._db:
            self._db.execute(
                "DELETE FROM auth_sessions WHERE session_hash = ?",
                (session_hash,),
            )


def _prompt_password():
    password = getpass.getpass("Password (min 12 characters): ")
    confirmation = getpass.getpass("Confirm password: ")
    if not hmac.compare_digest(password, confirmation):
        raise ValueError("Passwords do not match")
    return password


def main():
    from config import AUTH_DB_FILE, AUTH_SECRET_FILE

    parser = argparse.ArgumentParser(description="Manage local Sentinel panel accounts")
    parser.add_argument("command", choices=("add-user", "change-password", "remove-user"))
    args = parser.parse_args()
    store = AuthStore(AUTH_DB_FILE, AUTH_SECRET_FILE)
    try:
        username = input("Username: ")
        if args.command == "add-user":
            store.add_user(username, _prompt_password())
            print("User added.")
        elif args.command == "change-password":
            store.change_password(username, _prompt_password())
            print("Password changed; existing sessions were revoked.")
        else:
            store.remove_user(username)
            print("User removed; their sessions were revoked.")
    except (ValueError, EOFError) as exc:
        print(str(exc), file=sys.stderr)
        raise SystemExit(1) from exc
    finally:
        store.close()


if __name__ == "__main__":
    main()
