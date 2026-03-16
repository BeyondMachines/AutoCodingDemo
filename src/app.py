import os
import logging
import requests
from flask import Flask, request, jsonify
from werkzeug.utils import secure_filename
from werkzeug.security import generate_password_hash

# Initialize Flask App
app = Flask(__name__)

# Security Configuration from Environment Variables
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY')
app.config['UPLOAD_FOLDER'] = os.environ.get('UPLOAD_FOLDER', '/tmp/uploads')
app.config['MAX_CONTENT_LENGTH'] = int(os.environ.get('MAX_CONTENT_LENGTH', 16 * 1024 * 1024))
WEBHOOK_URL = os.environ.get('WEBHOOK_URL')

# Validation for mandatory configuration
if not app.config['SECRET_KEY']:
    raise ValueError("No SECRET_KEY set for Flask application")

# Ensure upload directory exists
if not os.path.exists(app.config['UPLOAD_FOLDER']):
    os.makedirs(app.config['UPLOAD_FOLDER'], mode=0o755)

# Setup Logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

def trigger_webhook(filename):
    """
    Sends a POST request to the configured webhook URL.
    """
    if not WEBHOOK_URL:
        logger.warning("Webhook notification skipped: WEBHOOK_URL not configured")
        return

    payload = {"filename": filename, "event": "file_upload_success"}
    try:
        # Secure timeout and status check
        response = requests.post(WEBHOOK_URL, json=payload, timeout=10)
        response.raise_for_status()
        logger.info(f"Webhook notification sent for {filename}")
    except requests.exceptions.RequestException as e:
        logger.error(f"Failed to send webhook notification: {str(e)}")

@app.route('/register', methods=['POST'])
def register_user():
    """
    Example endpoint demonstrating secure password hashing.
    """
    data = request.get_json()
    if not data or 'username' not in data or 'password' not in data:
        return jsonify({"error": "Invalid input"}), 400

    # generate_password_hash uses PBKDF2 with SHA256 (or scrypt depending on version)
    hashed_password = generate_password_hash(data['password'])
    
    # Logic to save user to DB would go here
    return jsonify({"status": "user_created"}), 201

@app.route('/upload', methods=['POST'])
def upload_file():
    """
    Handles file upload, saves to disk, and triggers webhook.
    """
    if 'file' not in request.files:
        return jsonify({"error": "No file part"}), 400
    
    file = request.files['file']
    if file.filename == '':
        return jsonify({"error": "No selected file"}), 400

    # Input Validation: Sanitize filename
    filename = secure_filename(file.filename)
    if not filename:
        return jsonify({"error": "Invalid filename"}), 400

    file_path = os.path.join(app.config['UPLOAD_FOLDER'], filename)

    try:
        # Save file to secure location
        file.save(file_path)

        # Logic to save metadata to Database would go here
        # db.session.add(FileRecord(filename=filename))

        # Notify via Webhook
        trigger_webhook(filename)

        return jsonify({"message": "File processed successfully", "filename": filename}), 200

    except Exception as e:
        logger.error(f"File processing error: {str(e)}")
        return jsonify({"error": "An internal error occurred"}), 500

if __name__ == '__main__':
    # Production deployment should use a WSGI server like Gunicorn
    # Debug mode is explicitly disabled
    app.run(
        host=os.environ.get('HOST', '0.0.0.0'),
        port=int(os.environ.get('PORT', 5000)),
        debug=False
    )
切实