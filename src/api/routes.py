import os
from flask import Blueprint, request, jsonify, current_app
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from werkzeug.security import check_password_hash
from werkzeug.utils import secure_filename

# Configuration from environment variables
UPLOAD_FOLDER = os.getenv('UPLOAD_FOLDER', '/tmp/uploads')
MAX_CONTENT_LENGTH = int(os.getenv('MAX_CONTENT_LENGTH', 16 * 1024 * 1024))
ALLOWED_EXTENSIONS = {'png', 'jpg', 'jpeg', 'pdf', 'docx'}

# Initialize Blueprint
api_bp = Blueprint('api', __name__)

# Initialize Limiter with remote address as key
# In production, ensure the reverse proxy headers are trusted (e.g., using ProxyFix)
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
    Sensitive endpoint: Stricter rate limit to prevent brute force.
    Validates credentials and returns a session/token.
    """
    data = request.get_json(silent=True)
    if not data or 'username' not in data or 'password' not in data:
        return jsonify({"error": "Invalid request"}), 400

    username = data.get('username')
    password = data.get('password')

    # Security: Use a timing-safe comparison via check_password_hash
    # User lookups should be against a secure database (mocked here)
    # The ADMIN_HASH should be a pre-computed scrypt/bcrypt hash stored in ENV
    admin_hash = os.getenv('ADMIN_HASH')
    admin_user = os.getenv('ADMIN_USER', 'admin')

    if username == admin_user and admin_hash:
        if check_password_hash(admin_hash, password):
            return jsonify({"status": "success", "message": "Authenticated"}), 200

    return jsonify({"error": "Unauthorized"}), 401

@api_bp.route('/password-reset', methods=['POST'])
@limiter.limit("3 per hour")
def request_password_reset():
    """
    Sensitive endpoint: Extremely strict limit to prevent enumeration and spam.
    """
    data = request.get_json(silent=True)
    if not data or 'email' not in data:
        return jsonify({"error": "Email required"}), 400

    email = data.get('email')
    if len(email) > 255 or '@' not in email:
        return jsonify({"error": "Invalid email format"}), 400

    # Business logic for password reset...
    return jsonify({"message": "If the account exists, a reset link has been sent."}), 200

@api_bp.route('/search', methods=['GET'])
@limiter.limit("10 per minute")
def high_resource_search():
    """
    High-resource endpoint: Limit frequency to prevent DB exhaustion.
    """
    query = request.args.get('q', '').strip()
    
    if not query:
        return jsonify({"error": "Query parameter 'q' is required"}), 400
    
    if len(query) < 3 or len(query) > 100:
        return jsonify({"error": "Query length must be between 3 and 100 characters"}), 400

    # Logic for intensive database search...
    return jsonify({"results": [], "query": query}), 200

@api_bp.route('/upload', methods=['POST'])
@limiter.limit("2 per minute")
def upload_document():
    """
    High-resource endpoint: Limits uploads to prevent disk exhaustion and DoS.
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
            os.makedirs(UPLOAD_FOLDER, mode=0o755)
            
        save_path = os.path.join(UPLOAD_FOLDER, filename)
        file.save(save_path)
        
        return jsonify({"message": "File uploaded successfully", "file": filename}), 201

    return jsonify({"error": "File type not allowed"}), 400

@api_bp.errorhandler(429)
def ratelimit_handler(e):
    return jsonify({"error": "Rate limit exceeded", "details": str(e.description)}), 429