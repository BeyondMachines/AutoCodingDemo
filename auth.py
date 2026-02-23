from flask import Blueprint, request, jsonify
from werkzeug.security import generate_password_hash
import sqlite3

auth_bp = Blueprint('auth', __name__)
DATABASE = 'database.db'

def get_db_connection():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn

@auth_bp.route('/register', methods=['POST'])
def register():
    data = request.get_json()

    if not data or not data.get('username') or not data.get('password'):
        return jsonify({"error": "Username and password are required"}), 400

    username = data.get('username')
    password = data.get('password')
    hashed_password = generate_password_hash(password)

    db = get_db_connection()
    try:
        db.execute(
            'INSERT INTO users (username, password) VALUES (?, ?)',
            (username, hashed_password)
        )
        db.commit()
    except sqlite3.IntegrityError:
        return jsonify({"error": "Username already exists"}), 409
    except sqlite3.OperationalError:
        # Handle case where table might not exist yet
        return jsonify({"error": "Database configuration error"}), 500
    finally:
        db.close()

    return jsonify({"message": "User registered successfully"}), 201