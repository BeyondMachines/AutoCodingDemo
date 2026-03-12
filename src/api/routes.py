import os
from flask import Blueprint, request, jsonify
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from werkzeug.security import check_password_hash
from werkzeug.utils import secure_filename
from flask_jwt_extended import (
    create_access_token,
    jwt_required
)
from src.auth import User, db

# Configuration from environment variables
UPLOAD_FOLDER = os.getenv('UPLOAD_FOLDER', '/tmp/uploads')
ALLOWED_EXTENSIONS = {'png', 'jpg', 'jpeg', 'pdf', 'docx'}

# Initialize Blueprint
api_bp = Blueprint('api', __name__)

@api_bp.record_once
def on_load(state):
    """
    Configure the application context with strict security requirements.
    Fails startup if critical secrets are missing.
    """
    jwt_secret = os.getenv('JWT_SECRET_KEY')
    if not jwt_secret:
        raise RuntimeError("JWT_SECRET_KEY environment variable is not set. Application cannot start.")
    
    state.app.config['JWT_SECRET_KEY'] = jwt_secret
    state.app.config['MAX_CONTENT_LENGTH'] = int(os.getenv('MAX_CONTENT_LENGTH', 16 * 1024 * 1024))

# Initialize Limiter with remote address as key
limiter = Limiter(
    key_func=get_remote_address,
    default_limits=[os.getenv("GLOBAL_RATE_LIMIT", "200 per day")]
)

def allowed_file(filename):
    return '.' in filename and \
           filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

@api_bp.route('/login', methods=['POST'])
@limiter.limit("5 per minute")
def login():
    """
    Secure login using database-backed authentication and JWT.
    Corrected to use proper attribute names and query interface.
    """
    data = request.get_json(silent=True)
    if not data or 'username' not in data or 'password' not in data:
        return jsonify({"error": "Invalid request"}), 400

    username = data.get('username')
    password = data.get('password')

    # Security: Use the correct SQLAlchemy query pattern and attribute name 'hashed_password'
    user = db.session.execute(db.select(User).filter_by(username=username)).scalar_one_or_none()

    if user and check_password_hash(user.hashed_password, password):
        # Generate JWT token for subsequent authenticated requests
        access_token = create_access_token(identity=str(user.id))
        return jsonify({"status": "success", "access_token": access_token}), 200

    return jsonify({"error": "Unauthorized"}), 401

@api_bp.route('/password-reset', methods=['POST'])
@limiter.limit("3 per hour")
def request_password_reset():
    """
    Sensitive endpoint: Rate limited.
    Removed jwt_required to allow unauthenticated users to initiate reset.
    """
    data = request.get_json(silent=True)
    if not data or 'email' not in data:
        return jsonify({"error": "Email required"}), 400

    email = data.get('email')
    if not email or len(email) > 255 or '@' not in email:
        return jsonify({"error": "Invalid email format"}), 400

    # Business logic for password reset...
    return jsonify({"message": "If the account exists, a reset link has been sent."}), 200

@api_bp.route('/search', methods=['GET'])
@jwt_required()
@limiter.limit("10 per minute")
def high_resource_search():
    """
    High-resource endpoint: Requires authentication and query validation.
    """
    query = request.args.get('q', '').strip()
    
    if not query:
        return jsonify({"error": "Query parameter 'q' is required"}), 400
    
    if len(query) < 3 or len(query) > 100:
        return jsonify({"error": "Query length must be between 3 and 100 characters"}), 400

    # Intensive database search logic...
    return jsonify({"results": [], "query": query}), 200

@api_bp.route('/upload', methods=['POST'])
@jwt_required()
@limiter.limit("2 per minute")
def upload_document():
    """
    High-resource endpoint: Requires authentication and enforces strict file limits.
    """
    if 'file' not in request.files:
        return jsonify({"error": "No file part"}), 400
    
    file = request.files['file']
    if file.filename == '':
        return jsonify({"error": "No selected file"}), 400
    
    if file and allowed_file(file.filename):
        # Security: Always use secure_filename to prevent path traversal
        filename = secure_filename(file.filename)
        
        if not os.path.exists(UPLOAD_FOLDER):
            try:
                os.makedirs(UPLOAD_FOLDER, mode=0o755)
            except OSError:
                return jsonify({"error": "Server configuration error"}), 500
            
        save_path = os.path.join(UPLOAD_FOLDER, filename)
        
        # Safety check to ensure final path is within UPLOAD_FOLDER
        if not os.path.abspath(save_path).startswith(os.path.abspath(UPLOAD_FOLDER)):
            return jsonify({"error": "Invalid file path"}), 400
            
        file.save(save_path)
        return jsonify({"message": "File uploaded successfully", "file": filename}), 201

    return jsonify({"error": "File type not allowed"}), 400

@api_bp.errorhandler(429)
def ratelimit_handler(e):
    return jsonify({
        "error": "Rate limit exceeded",
        "details": str(e.description)
    }), 429

@api_bp.errorhandler(413)
def request_entity_too_large(e):
    return jsonify({
        "error": "File too large",
        "details": "The uploaded file exceeds the maximum allowed size."
    }), 413