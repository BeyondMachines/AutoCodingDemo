import os
import psycopg2
from psycopg2 import errors
from flask import Flask, request, jsonify
from argon2 import PasswordHasher
from email_validator import validate_email, EmailNotValidError

# Configure application
app = Flask(__name__)
ph = PasswordHasher()

# Configuration from environment variables
DATABASE_URL = os.environ.get("DATABASE_URL")
# Debug mode is False by default
DEBUG = os.environ.get("FLASK_DEBUG", "False").lower() == "true"

def get_db_connection():
    """Establish a connection to the database."""
    return psycopg2.connect(DATABASE_URL)

@app.route("/register", methods=["POST"])
def register():
    """
    Handles user registration.
    Expects JSON: {"email": "user@example.com", "password": "securepassword"}
    """
    # 1. Validate Request Body
    data = request.get_json()
    if not data:
        return jsonify({"error": "Invalid request: Missing JSON body"}), 400

    email = data.get("email")
    password = data.get("password")

    # 2. Input Validation
    if not email or not password:
        return jsonify({"error": "Email and password are required"}), 400

    # Validate email format
    try:
        # We don't perform DNS checks here to maintain performance and privacy
        valid = validate_email(email, check_deliverability=False)
        email = valid.email
    except EmailNotValidError:
        return jsonify({"error": "Invalid email format"}), 400

    # Enforce minimum password security
    if len(password) < 12:
        return jsonify({"error": "Password must be at least 12 characters long"}), 400
    if len(password) > 128:
        return jsonify({"error": "Password exceeds maximum allowed length"}), 400

    # 3. Secure Password Hashing
    # Argon2 is the winner of the Password Hashing Competition (PHC)
    password_hash = ph.hash(password)

    # 4. Database Persistence
    conn = None
    try:
        conn = get_db_connection()
        with conn.cursor() as cur:
            # Use parameterized query to prevent SQL injection
            query = "INSERT INTO users (email, password_hash) VALUES (%s, %s);"
            cur.execute(query, (email, password_hash))
        
        conn.commit()
        return jsonify({"message": "User registered successfully"}), 201

    except errors.UniqueViolation:
        if conn:
            conn.rollback()
        return jsonify({"error": "An account with this email already exists"}), 409

    except Exception as e:
        if conn:
            conn.rollback()
        # Log the actual exception in a production monitoring tool, 
        # but don't leak internals to the client.
        return jsonify({"error": "An internal error occurred"}), 500

    finally:
        if conn:
            conn.close()

if __name__ == "__main__":
    # Ensure production configuration
    app.run(debug=DEBUG)
遮罩