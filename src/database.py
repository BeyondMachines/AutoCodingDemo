import os
import sqlite3
import logging
from contextlib import contextmanager

# Database configuration from environment variables
# For SQLite, we define the path to the database file.
DB_PATH = os.environ.get("DB_PATH", "app_database.db")

# Logging setup for production monitoring
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

@contextmanager
def get_db_cursor(commit=False):
    """
    Context manager to safely obtain a database connection and cursor.
    Ensures the connection is closed and manages transaction lifecycle.
    """
    conn = sqlite3.connect(DB_PATH)
    # Enable foreign key support for SQLite
    conn.execute("PRAGMA foreign_keys = ON;")
    cursor = conn.cursor()
    try:
        yield cursor
        if commit:
            conn.commit()
    except Exception as e:
        conn.rollback()
        logger.error("Database transaction error: %s", e)
        raise
    finally:
        cursor.close()
        conn.close()

def execute_query(query, params=None, fetch=False):
    """
    Executes a raw SQL query safely using parameterized inputs to prevent SQL injection.
    
    :param query: SQL query string with placeholders (e.g., ?)
    :param params: Tuple or dict of parameters to be safely bound to the query
    :param fetch: Boolean indicating whether to return fetch results
    :return: List of results if fetch is True, else None
    """
    if not isinstance(query, str):
        raise ValueError("SQL query must be a string.")

    # We use commit=True by default for execute_query to ensure changes are persisted
    # but the context manager handles the logic.
    with get_db_cursor(commit=True) as cursor:
        cursor.execute(query, params or ())
        if fetch:
            return cursor.fetchall()
        return None

def initialize_schema():
    """
    Initializes the database schema including the users and images tables.
    """
    # SQLite uses INTEGER PRIMARY KEY AUTOINCREMENT for SERIAL equivalent
    # and handles booleans as integers (0 or 1).
    users_schema = """
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        email TEXT UNIQUE NOT NULL,
        hashed_password TEXT NOT NULL,
        is_admin INTEGER DEFAULT 0,
        reset_token TEXT
    );
    """
    
    # Table for image metadata as per task description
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
        logger.info("Schema synchronization complete. Database at: %s", DB_PATH)
    except Exception as e:
        logger.error("Failed to initialize schema: %s", e)
        raise

if __name__ == "__main__":
    # Initialize schema if run directly
    initialize_schema()