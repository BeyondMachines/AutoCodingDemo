import os
import logging
from contextlib import contextmanager
from psycopg2 import pool, DatabaseError

# Database configuration from environment variables
DB_HOST = os.environ.get("DB_HOST", "localhost")
DB_PORT = os.environ.get("DB_PORT", "5432")
DB_NAME = os.environ.get("DB_NAME")
DB_USER = os.environ.get("DB_USER")
DB_PASSWORD = os.environ.get("DB_PASSWORD")
DB_MIN_CONN = int(os.environ.get("DB_MIN_CONN", "1"))
DB_MAX_CONN = int(os.environ.get("DB_MAX_CONN", "20"))

# Logging setup for production monitoring
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Validate that sensitive credentials are provided
if not all([DB_NAME, DB_USER, DB_PASSWORD]):
    logger.critical("Database environment variables DB_NAME, DB_USER, and DB_PASSWORD must be set.")
    raise EnvironmentError("Database configuration missing from environment.")

try:
    # Initialize a threaded connection pool for high-concurrency environments
    _pool = pool.ThreadedConnectionPool(
        DB_MIN_CONN,
        DB_MAX_CONN,
        dbname=DB_NAME,
        user=DB_USER,
        password=DB_PASSWORD,
        host=DB_HOST,
        port=DB_PORT
    )
    logger.info("Database connection pool initialized.")
except DatabaseError as e:
    logger.error("Failed to initialize database connection pool: %s", e)
    raise

@contextmanager
def get_db_cursor(commit=False):
    """
    Context manager to safely obtain a database connection and cursor from the pool.
    Ensures connection is returned to the pool and manages transaction lifecycle.
    """
    conn = _pool.getconn()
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
        _pool.putconn(conn)

def execute_query(query, params=None, fetch=False):
    """
    Executes a raw SQL query safely using parameterized inputs to prevent SQL injection.
    
    :param query: SQL query string with placeholders (e.g., %s)
    :param params: Tuple or dict of parameters to be safely bound to the query
    :param fetch: Boolean indicating whether to return fetch results
    :return: List of results if fetch is True, else None
    """
    if not isinstance(query, str):
        raise ValueError("SQL query must be a string.")

    with get_db_cursor(commit=True) as cursor:
        cursor.execute(query, params or ())
        if fetch:
            return cursor.fetchall()
        return None

def initialize_schema():
    """
    Initializes the users table. 
    Corresponds to the following schema.sql:
    
    CREATE TABLE IF NOT EXISTS users (
        id SERIAL PRIMARY KEY,
        email VARCHAR(255) UNIQUE NOT NULL,
        hashed_password TEXT NOT NULL,
        is_admin BOOLEAN DEFAULT FALSE,
        reset_token TEXT
    );
    """
    schema_sql = """
    CREATE TABLE IF NOT EXISTS users (
        id SERIAL PRIMARY KEY,
        email VARCHAR(255) UNIQUE NOT NULL,
        hashed_password TEXT NOT NULL,
        is_admin BOOLEAN DEFAULT FALSE,
        reset_token TEXT
    );
    """
    try:
        execute_query(schema_sql)
        logger.info("Schema synchronization complete.")
    except Exception as e:
        logger.error("Failed to initialize schema: %s", e)
        raise

if __name__ == "__main__":
    # Optional: Initialize schema if run directly
    initialize_schema()