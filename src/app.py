import os
import uuid
from functools import wraps
from flask import Flask, request, jsonify
from werkzeug.utils import secure_filename
from werkzeug.security import check_password_hash
from PIL import Image, UnidentifiedImageError
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

# Attempting to integrate existing configuration as requested
try:
    from config.upload_settings import UploadSettings
except ImportError:
    # Fallback/Mock if the external file is not present in the environment
    class UploadSettings:
        ALLOWED_EXTENSIONS = {'png', 'jpg', 'jpeg', 'gif', 'webp'}
        ALLOWED_MIME_TYPES = {'image/png', 'image/jpeg', 'image/gif', 'image/webp'}
        MAX_CONTENT_LENGTH = 5 * 1024 * 1024
        MAX_IMAGE_PIXELS = 10000000
        TARGET_WIDTH = 800
        TARGET_HEIGHT = 800

app = Flask(__name__)

# Configuration
app.config['UPLOAD_FOLDER'] = os.getenv('UPLOAD_FOLDER', 'uploads')
app.config['MAX_CONTENT_LENGTH'] = int(os.getenv('MAX_CONTENT_LENGTH', UploadSettings.MAX_CONTENT_LENGTH))
AUTH_TOKEN_HASH = os.getenv('UPLOAD_AUTH_TOKEN_HASH')  # Expected to be a werkzeug hash

# Initialize Rate Limiter
limiter = Limiter(
    key_func=get_remote_address,
    app=app,
    default_limits=["200 per day", "50 per hour"],
    storage_uri="memory://"
)

# Security: Set Pillow pixel limit to prevent decompression bombs
Image.MAX_IMAGE_PIXELS = getattr(UploadSettings, 'MAX_IMAGE_PIXELS', 10000000)

# Ensure upload directory exists
os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)

def require_auth(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        auth_header = request.headers.get('Authorization')
        if not auth_header or not auth_header.startswith('Bearer '):
            return jsonify({"error": "Unauthorized: Missing or invalid token format"}), 401
        
        token = auth_header.split(" ")[1]
        # Validate the token against the stored hash
        if not AUTH_TOKEN_HASH or not check_password_hash(AUTH_TOKEN_HASH, token):
            return jsonify({"error": "Unauthorized: Invalid credentials"}), 401
        return f(*args, **kwargs)
    return decorated

def is_allowed_file(file):
    if not file or not file.filename:
        return False
    
    # Extension validation
    ext_allowed = '.' in file.filename and \
                  file.filename.rsplit('.', 1)[1].lower() in UploadSettings.ALLOWED_EXTENSIONS
    
    # MIME type validation (as requested via UploadSettings integration)
    mime_allowed = file.content_type in getattr(UploadSettings, 'ALLOWED_MIME_TYPES', [])
    
    return ext_allowed and mime_allowed

@app.route('/upload', methods=['POST'])
@require_auth
@limiter.limit("10 per minute")  # Specific rate limit for uploads
def upload_image():
    if 'image' not in request.files:
        return jsonify({"error": "No file part"}), 400
    
    file = request.files['image']
    
    if file.filename == '':
        return jsonify({"error": "No selected file"}), 400

    if not is_allowed_file(file):
        return jsonify({"error": "File type or MIME type not allowed"}), 400

    try:
        # Secure the filename and generate a unique ID to prevent path traversal and collisions
        original_filename = secure_filename(file.filename)
        extension = original_filename.rsplit('.', 1)[1].lower()
        unique_filename = f"{uuid.uuid4().hex}.{extension}"
        save_path = os.path.join(app.config['UPLOAD_FOLDER'], unique_filename)

        # Open image and validate
        img = Image.open(file.stream)
        
        # Verify image integrity
        img.verify()
        
        # Re-open after verify (verify closes the file pointer)
        file.stream.seek(0)
        img = Image.open(file.stream)

        # Resize using Lanczos for high-quality downsampling
        target_size = (
            int(os.getenv('TARGET_WIDTH', UploadSettings.TARGET_WIDTH)),
            int(os.getenv('TARGET_HEIGHT', UploadSettings.TARGET_HEIGHT))
        )
        img.thumbnail(target_size, Image.Resampling.LANCZOS)

        # Handle RGBA to RGB conversion for JPEGs to prevent save errors
        if extension in ['jpg', 'jpeg'] and img.mode in ("RGBA", "P"):
            img = img.convert("RGB")

        # Save to filesystem
        img.save(save_path)

        return jsonify({
            "message": "File uploaded and resized successfully",
            "filename": unique_filename,
            "dimensions": img.size
        }), 201

    except UnidentifiedImageError:
        return jsonify({"error": "Invalid image format"}), 400
    except Exception as e:
        # Log error internally here (e.g., app.logger.error(e))
        return jsonify({"error": "An internal error occurred"}), 500

if __name__ == '__main__':
    host = os.getenv('HOST', '0.0.0.0')
    port = int(os.getenv('PORT', 5000))
    # Debug mode explicitly False
    app.run(host=host, port=port, debug=False)