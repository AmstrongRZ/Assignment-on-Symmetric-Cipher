import sqlite3
from typing import Optional, List
import time

from config import DATABASE_PATH


def get_connection():
    conn = sqlite3.connect(DATABASE_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_connection()
    cur = conn.cursor()

    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            avatar_path TEXT
        );
        """
    )

    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS files (
            id TEXT PRIMARY KEY,
            owner_id INTEGER NOT NULL,
            filename_original TEXT NOT NULL,
            storage_path TEXT NOT NULL,
            algorithm TEXT NOT NULL,
            mode TEXT,
            salt BLOB NOT NULL,
            iv_or_nonce BLOB,
            ciphertext BLOB NOT NULL,
            size_plain INTEGER,
            size_cipher INTEGER,
            created_at REAL NOT NULL,
            FOREIGN KEY(owner_id) REFERENCES users(id)
        );
        """
    )

    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS shares (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            file_id TEXT NOT NULL,
            shared_with_user_id INTEGER NOT NULL,
            created_at REAL NOT NULL,
            UNIQUE(file_id, shared_with_user_id),
            FOREIGN KEY(file_id) REFERENCES files(id),
            FOREIGN KEY(shared_with_user_id) REFERENCES users(id)
        );
        """
    )

    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            file_id TEXT,
            operation TEXT NOT NULL,
            algorithm TEXT NOT NULL,
            mode TEXT,
            time_ms REAL,
            size_in INTEGER,
            size_out INTEGER,
            created_at REAL NOT NULL,
            FOREIGN KEY(user_id) REFERENCES users(id),
            FOREIGN KEY(file_id) REFERENCES files(id)
        );
        """
    )

    conn.commit()
    conn.close()


# User helpers

def create_user(username: str, password_hash: str, avatar_path: Optional[str] = None) -> bool:
    try:
        conn = get_connection()
        conn.execute(
            "INSERT INTO users (username, password_hash, avatar_path) VALUES (?, ?, ?)",
            (username, password_hash, avatar_path),
        )
        conn.commit()
        return True
    except sqlite3.IntegrityError:
        return False
    finally:
        conn.close()


def get_user_by_username(username: str) -> Optional[sqlite3.Row]:
    conn = get_connection()
    row = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    conn.close()
    return row


def get_user_by_id(user_id: int) -> Optional[sqlite3.Row]:
    conn = get_connection()
    row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    conn.close()
    return row


# File helpers

def add_file_record(
    file_id: str,
    owner_id: int,
    filename_original: str,
    storage_path: str,
    algorithm: str,
    mode: Optional[str],
    salt: bytes,
    iv_or_nonce: Optional[bytes],
    ciphertext: bytes,
    size_plain: int,
    size_cipher: int,
) -> None:
    conn = get_connection()
    conn.execute(
        """
        INSERT INTO files (id, owner_id, filename_original, storage_path, algorithm, mode, salt, iv_or_nonce, ciphertext, size_plain, size_cipher, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            file_id,
            owner_id,
            filename_original,
            storage_path,
            algorithm,
            mode,
            salt,
            iv_or_nonce,
            ciphertext,
            size_plain,
            size_cipher,
            time.time(),
        ),
    )
    conn.commit()
    conn.close()


def get_file_by_id(file_id: str) -> Optional[sqlite3.Row]:
    conn = get_connection()
    row = conn.execute("SELECT * FROM files WHERE id = ?", (file_id,)).fetchone()
    conn.close()
    return row


def list_files_by_owner(owner_id: int) -> List[sqlite3.Row]:
    conn = get_connection()
    rows = conn.execute("SELECT * FROM files WHERE owner_id = ? ORDER BY created_at DESC", (owner_id,)).fetchall()
    conn.close()
    return rows


def list_files_shared_with(user_id: int) -> List[sqlite3.Row]:
    conn = get_connection()
    rows = conn.execute(
        """
        SELECT f.* FROM files f
        JOIN shares s ON s.file_id = f.id
        WHERE s.shared_with_user_id = ?
        ORDER BY f.created_at DESC
        """,
        (user_id,),
    ).fetchall()
    conn.close()
    return rows


def add_share(file_id: str, shared_with_user_id: int) -> bool:
    try:
        conn = get_connection()
        conn.execute(
            "INSERT OR IGNORE INTO shares (file_id, shared_with_user_id, created_at) VALUES (?, ?, ?)",
            (file_id, shared_with_user_id, time.time()),
        )
        conn.commit()
        return True
    finally:
        conn.close()


def user_has_access(user_id: int, file_row: sqlite3.Row) -> bool:
    if user_id == file_row["owner_id"]:
        return True
    conn = get_connection()
    row = conn.execute(
        "SELECT 1 FROM shares WHERE file_id = ? AND shared_with_user_id = ?",
        (file_row["id"], user_id),
    ).fetchone()
    conn.close()
    return row is not None


# Logs & metrics

def add_log(
    user_id: Optional[int],
    file_id: Optional[str],
    operation: str,
    algorithm: str,
    mode: Optional[str],
    time_ms: Optional[float],
    size_in: Optional[int],
    size_out: Optional[int],
):
    conn = get_connection()
    conn.execute(
        """
        INSERT INTO logs (user_id, file_id, operation, algorithm, mode, time_ms, size_in, size_out, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (user_id, file_id, operation, algorithm, mode, time_ms, size_in, size_out, time.time()),
    )
    conn.commit()
    conn.close()


def get_performance_stats():
    conn = get_connection()
    rows = conn.execute(
        """
        SELECT algorithm, COALESCE(mode, 'STREAM') as mode, operation,
               AVG(time_ms) as avg_time_ms, AVG(size_in) as avg_size_in,
               AVG(size_out) as avg_size_out, COUNT(1) as n
        FROM logs
        GROUP BY algorithm, mode, operation
        ORDER BY algorithm, mode, operation
        """
    ).fetchall()
    conn.close()
    return rows
