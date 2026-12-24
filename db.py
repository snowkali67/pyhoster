"""قاعدة بيانات الموقع (SQLite): الحسابات والأكواد. يقرؤها الخادم فقط."""
import hashlib
import hmac
import os
import secrets
import sqlite3
import threading
import time

from runner import DATA

PATH = DATA / "app.db"
SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL UNIQUE,
    salt TEXT NOT NULL, hash TEXT NOT NULL, is_admin INTEGER NOT NULL DEFAULT 0,
    disabled INTEGER NOT NULL DEFAULT 0, created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS bots (
    num INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT NOT NULL UNIQUE,
    user_id INTEGER NOT NULL REFERENCES users(id), name TEXT NOT NULL, code TEXT NOT NULL,
    requirements TEXT NOT NULL, enabled INTEGER NOT NULL, created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
-- الحسابات لا تُحذف أبداً
CREATE TRIGGER IF NOT EXISTS keep_users BEFORE DELETE ON users
BEGIN SELECT RAISE(ABORT, 'accounts cannot be deleted'); END;
"""


class Database:
    def __init__(self):
        self.lock = threading.Lock()
        self.conn = None

    def open(self):
        DATA.mkdir(parents=True, exist_ok=True)
        os.chmod(DATA, 0o711)
        os.close(os.open(PATH, os.O_CREAT, 0o600))
        os.chmod(PATH, 0o600)
        self.conn = sqlite3.connect(PATH, check_same_thread=False, isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)
        self.run("INSERT OR IGNORE INTO settings VALUES ('secret', ?)", secrets.token_hex(32))
        self.run("INSERT OR IGNORE INTO settings VALUES ('registration', '1')")
        self.ensure_admin(os.environ.get("ADMIN_PASSWORD"))

    def run(self, sql, *args):
        with self.lock:
            return self.conn.execute(sql, args).lastrowid

    def all(self, sql, *args) -> list[dict]:
        with self.lock:
            return [dict(r) for r in self.conn.execute(sql, args)]

    def one(self, sql, *args) -> dict | None:
        rows = self.all(sql, *args)
        return rows[0] if rows else None

    def setting(self, key):
        return self.one("SELECT value FROM settings WHERE key=?", key)["value"]

    @staticmethod
    def digest(password: str, salt: str) -> str:
        return hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), n=2**14, r=8, p=1).hex()

    def create_user(self, username: str, password: str, is_admin=False) -> int:
        salt = secrets.token_hex(16)
        return self.run("INSERT INTO users (username, salt, hash, is_admin, created) VALUES (?,?,?,?,?)",
                        username, salt, self.digest(password, salt), int(is_admin), time.time())

    def set_password(self, user_id: int, password: str):
        salt = secrets.token_hex(16)
        self.run("UPDATE users SET salt=?, hash=? WHERE id=?", salt, self.digest(password, salt), user_id)

    def verify(self, user: dict | None, password: str) -> bool:
        if not user:
            return False
        return hmac.compare_digest(self.digest(password, user["salt"]), user["hash"])

    def ensure_admin(self, password: str | None):
        """كلمة مرور الأدمن مصدرها المتغير ADMIN_PASSWORD."""
        if not password:
            return
        admin = self.one("SELECT * FROM users WHERE username='admin'")
        if not admin:
            self.create_user("admin", password, True)
        elif not self.verify(admin, password):
            self.set_password(admin["id"], password)

    def backup(self, target: str):
        copy = sqlite3.connect(target)
        with self.lock:
            self.conn.backup(copy)
        copy.close()


db = Database()
