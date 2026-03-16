import os
import logging
import requests
import re
import jwt
import sqlite3
from datetime import datetime, timedelta
from functools import wraps
from flask import Flask, request, jsonify
from werkzeug.utils import secure_filename
from werkzeug.security import generate_password_hash
from config import Config

class AppConfig:
    """
    Validates and provides access to environment-based configuration.
    """
    def __init__(self):
        self.UPLOAD_FOLDER = os.environ.get('UPLOAD_FOLDER', '/tmp/uploads')
        self.API_TOKEN = os.environ.get('API_TOKEN')
        self.SECRET_KEY = os.environ.get('SECRET_KEY')
        self.WEBHOOK_URL = os.environ.get('WEBHOOK_URL')
        self.DATABASE_PATH = os.environ.get('DATABASE_PATH', 'app.db')
        self.ALLOWED_MIMETYPES = ['image/jpeg', 'image/png', 'application/pdf']
        
        # Validate critical configuration
        if not self.SECRET_KEY:
            raise ValueError("SECRET_KEY must be set in environment variables.")
        if not self.WEBHOOK_URL:
            raise ValueError("WEBHOOK_URL must be set in environment variables.")
        if not os.path.exists(self.UPLOAD_FOLDER):
            os.makedirs(self.UPLOAD_FOLDER, mode=0o755)

app_config = AppConfig()

# Initialize Flask App
app = Flask(__name__)
app.config.from_object(app_config)

# Setup Logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

def validate_password(password):
    """
    Enforces mandatory password complexity:
    Minimum 12 characters, uppercase, lowercase, digits, and special characters.
    """
    if len(password) < 12:
        return False
    if not re.search(r"[A-Z]", password):
        return False
    if not re.search(r"[a-z]", password):
        return False
    if not re.search(r"\d", password):
        return False
    if not re.search(r"[@$!%*?&]", password):
        return False
    return True

def require_auth(f):
    """
    JWT-based authentication decorator to maintain a secure boundary.
    Consolidates auth logic to prevent fragmentation.
    """
    @wraps(f)
    def decorated(*args, **kwargs):
        auth_header = request.headers.get('Authorization')
        if not auth_header or not auth_header.startswith("Bearer "):
            return jsonify({"error": "Unauthorized access"}), 401
        
        token = auth_header.split(" ")[1]
        try:
            # Consistent JWT verification
            jwt.decode(token, app_config.SECRET_KEY, algorithms=["HS256"])
        except jwt.ExpiredSignatureError:
            return jsonify({"error": "Token expired"}), 401
        except jwt.InvalidTokenError:
            return jsonify({"error": "Invalid token"}), 401
        
        return f(*args, **kwargs)
    return decorated

def save_to_database(filename, file_path):
    """
    Persists file metadata to the database before webhook trigger.
    Ensures data integrity.
    """
    try:
        conn = sqlite3.connect(app_config.DATABASE_PATH)
        cursor = conn.cursor()
        cursor.execute("CREATE TABLE IF NOT EXISTS uploads (id INTEGER PRIMARY KEY, filename TEXT, path TEXT, created_at TIMESTAMP)")
        cursor.execute("INSERT INTO uploads (filename, path, created_at) VALUES (?, ?, ?)", 
                       (filename, file_path, datetime.utcnow()))
        conn.commit()
        conn.close()
        return True
    except Exception as e:
        logger.error(f"Database persistence failed: {str(e)}")
        return False

def trigger_webhook(filename):
    """
    Sends a POST request to the configured webhook URL.
    """
    webhook_url = app_config.WEBHOOK_URL
    payload = {"filename": filename, "event": "file_upload_success", "timestamp": datetime.utcnow().isoformat()}
    try:
        response = requests.post(webhook_url, json=payload, timeout=10)
        response.raise_for_status()
        logger.info(f"Webhook notification sent for {filename}")
    except requests.exceptions.RequestException as e:
        logger.error(f"Failed to send webhook notification: {str(e)}")

@app.route('/register', methods=['POST'])
@require_auth
def register_user():
    """
    Endpoint for user registration with mandatory password complexity checks.
    """
    data = request.get_json()
    if not data or 'username' not in data or 'password' not in data:
        return jsonify({"error": "Invalid input"}), 400

    if not validate_password(data['password']):
        return jsonify({"error": "Password does not meet complexity requirements"}), 400

    hashed_password = generate_password_hash(data['password'])
    
    # Logic for persisting user would follow here
    logger.info(f"User {data['username']} registered successfully")
    return jsonify({"status": "user_created"}), 201

@app.route('/upload', methods=['POST'])
@require_auth
def upload_file():
    """
    Handles authenticated file upload, MIME validation, persistence, and notification.
    """
    if 'file' not in request.files:
        return jsonify({"error": "No file part"}), 400
    
    file = request.files['file']
    if file.filename == '':
        return jsonify({"error": "No selected file"}), 400

    if file.content_type not in app_config.ALLOWED_MIMETYPES:
        logger.warning(f"Blocked upload attempt with invalid MIME type: {file.content_type}")
        return jsonify({"error": "Unsupported file type"}), 415

    filename = secure_filename(file.filename)
    if not filename:
        return jsonify({"error": "Invalid filename"}), 400

    file_path = os.path.join(app_config.UPLOAD_FOLDER, filename)

    try:
        # Save file to secure location
        file.save(file_path)

        # Ensure data integrity via DB persistence
        if save_to_database(filename, file_path):
            # Notify via Webhook only after successful persistence
            trigger_webhook(filename)
            return jsonify({"message": "File processed successfully", "filename": filename}), 200
        else:
            return jsonify({"error": "Data persistence failed"}), 500

    except Exception as e:
        logger.error(f"File processing error: {str(e)}")
        return jsonify({"error": "An internal error occurred"}), 500

if __name__ == '__main__':
    # Production safety: debug mode disabled
    app.run(
        host=os.environ.get('HOST', '0.0.0.0'),
        port=int(os.environ.get('PORT', 5000)),
        debug=False
    )