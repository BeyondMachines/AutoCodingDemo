from flask import Blueprint, request, jsonify
from werkzeug.security import generate_password_hash, check_password_hash
import sqlite3
import os
from extensions import limiter
from marshmallow import Schema, fields, validate, ValidationError

auth_bp = Blueprint('auth', __name__)
DATABASE = os.getenv('DATABASE_PATH', 'database.db')

class AuthSchema(Schema):
    username = fields.Str(required=True, validate=validate.Length(min=3))
    password = fields.Str(required=True, validate=validate.Length(min=8))

auth_schema = AuthSchema()

def get_db_connection():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn

@auth_bp.route('/register', methods=['POST'])
@limiter.limit("5 per minute")
def register():
    json_data = request.get_json()
    if json_data is None:
        return jsonify({"error": "Invalid JSON"}), 400

    try:
        data = auth_schema.load(json_data)
    except ValidationError as err:
        return jsonify({"error": "Validation failed", "messages": err.messages}), 400

    username = data['username'].strip()
    password = data['password']
    
    # Re-verify length after stripping whitespace
    if len(username) < 3:
        return jsonify({"error": "Username must be at least 3 characters after trimming"}), 400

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
    json_data = request.get_json()
    if json_data is None:
        return jsonify({"error": "Invalid JSON"}), 400

    try:
        data = auth_schema.load(json_data)
    except ValidationError as err:
        return jsonify({"error": "Validation failed", "messages": err.messages}), 400

    username = data['username'].strip()
    password = data['password']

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