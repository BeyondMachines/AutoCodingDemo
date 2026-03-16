import os
import logging
import requests
from functools import wraps
from flask import Flask, request, jsonify
from werkzeug.utils import secure_filename
from werkzeug.security import generate_password_hash
from config import Config

# Initialize Flask App
app = Flask(__name__)
app.config.from_object(Config)

# Setup Logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Ensure upload directory exists
upload_folder = app.config.get('UPLOAD_FOLDER', '/tmp/uploads')
if not os.path.exists(upload_folder):
    os.makedirs(upload_folder, mode=0o755)

def require_auth(f):
    """
    Decorator to protect endpoints with the project's standard authentication.
    Expected Header: Authorization: Bearer <API_TOKEN>
    """
    @wraps(f)
    def decorated(*args, **kwargs):
        auth_header = request.headers.get('Authorization')
        api_token = app.config.get('API_TOKEN')
        if not api_token or not auth_header or auth_header != f"Bearer {api_token}":
            return jsonify({"error": "Unauthorized access"}), 401
        return f(*args, **kwargs)
    return decorated

def trigger_webhook(filename):
    """
    Sends a POST request to the configured webhook URL using validated config.
    """
    webhook_url = app.config.get('WEBHOOK_URL')
    if not webhook_url:
        logger.warning("Webhook notification skipped: WEBHOOK_URL not configured in Config class")
        return

    payload = {"filename": filename, "event": "file_upload_success"}
    try:
        # Secure timeout and status check
        response = requests.post(webhook_url, json=payload, timeout=10)
        response.raise_for_status()
        logger.info(f"Webhook notification sent for {filename}")
    except requests.exceptions.RequestException as e:
        logger.error(f"Failed to send webhook notification: {str(e)}")

@app.route('/register', methods=['POST'])
@require_auth
def register_user():
    """
    Endpoint for user registration, protected by authentication.
    """
    data = request.get_json()
    if not data or 'username' not in data or 'password' not in data:
        return jsonify({"error": "Invalid input"}), 400

    # Uses default Werkzeug hashing (PBKDF2/scrypt)
    hashed_password = generate_password_hash(data['password'])
    
    # User persistence logic would follow
    return jsonify({"status": "user_created"}), 201

@app.route('/upload', methods=['POST'])
@require_auth
def upload_file():
    """
    Handles authenticated file upload with MIME type validation.
    """
    if 'file' not in request.files:
        return jsonify({"error": "No file part"}), 400
    
    file = request.files['file']
    if file.filename == '':
        return jsonify({"error": "No selected file"}), 400

    # MIME type validation to prevent malicious script uploads
    allowed_mimetypes = app.config.get('ALLOWED_MIMETYPES', ['image/jpeg', 'image/png', 'application/pdf'])
    if file.content_type not in allowed_mimetypes:
        logger.warning(f"Blocked upload attempt with invalid MIME type: {file.content_type}")
        return jsonify({"error": "Unsupported file type"}), 415

    # Input Validation: Sanitize filename
    filename = secure_filename(file.filename)
    if not filename:
        return jsonify({"error": "Invalid filename"}), 400

    file_path = os.path.join(app.config.get('UPLOAD_FOLDER'), filename)

    try:
        # Save file to secure location
        file.save(file_path)

        # Notify via Webhook
        trigger_webhook(filename)

        return jsonify({"message": "File processed successfully", "filename": filename}), 200

    except Exception as e:
        logger.error(f"File processing error: {str(e)}")
        return jsonify({"error": "An internal error occurred"}), 500

if __name__ == '__main__':
    # Debug mode is explicitly disabled for production safety
    app.run(
        host=os.environ.get('HOST', '0.0.0.0'),
        port=int(os.environ.get('PORT', 5000)),
        debug=False
    )