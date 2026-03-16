import os
import sqlite3
import logging
from contextlib import contextmanager

# Database configuration: Ensure absolute path and use environment variables
# This helps in preventing directory traversal or confusion about DB location.
raw_db_path = os.environ.get("DB_PATH", "app_database.db")
DB_PATH = os.path.abspath(raw_db_path)

# Logging setup for production monitoring
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

def ensure_db_permissions(path):
    """
    Ensures the database file exists with restricted permissions (0600).
    """
    try:
        if not os.path.exists(path):
            # Create the file with 0600 permissions immediately
            fd = os.open(path, os.O_CREAT | os.O_WRONLY, 0o600)
            os.close(fd)
        else:
            # Ensure existing file has correct permissions
            os.chmod(path, 0o600)
    except OSError as e:
        logger.error("Failed to set permissions on database file: %s", e)
        raise

@contextmanager
def get_db(commit=False):
    """
    Context manager to safely obtain a database connection.
    This replaces the previous PostgreSQL-based 'get_db' and synchronizes
    the API for authentication modules.
    """
    ensure_db_permissions(DB_PATH)
    conn = sqlite3.connect(DB_PATH)
    # Enable foreign key support for SQLite
    conn.execute("PRAGMA foreign_keys = ON;")
    # Ensure rows are returned as dictionaries or accessible by name for compatibility
    conn.row_factory = sqlite3.Row
    
    try:
        yield conn
        if commit:
            conn.commit()
    except Exception as e:
        conn.rollback()
        logger.error("Database connection/transaction error: %s", e)
        raise
    finally:
        conn.close()

@contextmanager
def get_db_cursor(commit=False):
    """
    Context manager for backward compatibility and cursor-specific operations.
    """
    with get_db(commit=commit) as conn:
        cursor = conn.cursor()
        try:
            yield cursor
        finally:
            cursor.close()

def execute_query(query, params=None, fetch=False):
    """
    Executes a SQL query safely using parameterized inputs to prevent SQL injection.
    
    :param query: SQL query string with placeholders (e.g., ?)
    :param params: Tuple, list, or dict of parameters to be safely bound
    :param fetch: Boolean indicating whether to return fetch results
    :return: List of results if fetch is True, else None
    """
    if not isinstance(query, str):
        raise ValueError("SQL query must be a string.")
    
    if params is not None and not isinstance(params, (tuple, list, dict)):
        raise ValueError("Query parameters must be a tuple, list, or dict.")

    with get_db(commit=True) as conn:
        cursor = conn.cursor()
        cursor.execute(query, params or ())
        if fetch:
            return cursor.fetchall()
        return None

def initialize_schema():
    """
    Initializes the database schema.
    Includes the 'username' column in the users table to fix schema inconsistency.
    """
    # SQLite schema with 'username' column as required by User model/auth logic
    users_schema = """
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        email TEXT UNIQUE NOT NULL,
        hashed_password TEXT NOT NULL,
        is_admin INTEGER DEFAULT 0,
        reset_token TEXT
    );
    """
    
    # Table for image metadata
    images_schema = """
    CREATE TABLE IF NOT EXISTS images (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        filename TEXT NOT NULL,
        storage_path TEXT NOT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
    """
    
    try:
        execute_query(users_schema)
        execute_query(images_schema)
        logger.info("Schema synchronization complete. SQLite Database at: %s", DB_PATH)
    except Exception as e:
        logger.critical("Failed to initialize schema: %s", e)
        raise

if __name__ == "__main__":
    # Ensure Flask debug mode is not enabled via environment logic in production
    # and initialize the schema.
    initialize_schema()