from flask import Blueprint, request, jsonify
    from werkzeug.security import generate_password_hash, check_password_hash
    import sqlite3
    import os
    from extensions import limiter

    auth_bp = Blueprint('auth', __name__)
    DATABASE = os.getenv('DATABASE_PATH', 'database.db')

    def get_db_connection():
        conn = sqlite3.connect(DATABASE)
        conn.row_factory = sqlite3.Row
        return conn

    @auth_bp.route('/register', methods=['POST'])
    @limiter.limit("5 per minute")
    def register():
        data = request.get_json()

        if not data or not data.get('username') or not data.get('password'):
            return jsonify({"error": "Username and password are required"}), 400

        username = str(data.get('username')).strip()
        password = str(data.get('password'))

        if len(username) < 3 or len(password) < 8:
            return jsonify({"error": "Username (min 3) or password (min 8) too short"}), 400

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
            return jsonify({"error": "Database configuration error"}), 500
        finally:
            db.close()

        return jsonify({"message": "User registered successfully"}), 201

    @auth_bp.route('/login', methods=['POST'])
    @limiter.limit("5 per minute")
    def login():
        data = request.get_json()

        if not data or not data.get('username') or not data.get('password'):
            return jsonify({"error": "Username and password are required"}), 400

        username = str(data.get('username')).strip()
        password = str(data.get('password'))

        db = get_db_connection()
        try:
            user = db.execute(
                'SELECT password FROM users WHERE username = ?', 
                (username,)
            ).fetchone()
        except sqlite3.OperationalError:
            return jsonify({"error": "Database configuration error"}), 500
        finally:
            db.close()

        if user and check_password_hash(user['password'], password):
            return jsonify({"message": "Login successful"}), 200

        return jsonify({"error": "Invalid username or password"}), 401