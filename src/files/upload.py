import os
import magic
from flask import Flask, request, jsonify
from werkzeug.utils import secure_filename
from src.auth import token_required

app = Flask(__name__)

# Configuration from environment variables
UPLOAD_BASE_DIR = os.path.abspath(os.getenv("UPLOAD_BASE_DIR", "/tmp/uploads"))
MAX_CONTENT_LENGTH = int(os.getenv("MAX_CONTENT_LENGTH", str(16 * 1024 * 1024)))
ALLOWED_EXTENSIONS = set(os.getenv("ALLOWED_EXTENSIONS", "png,jpg,jpeg,pdf,txt,csv").split(","))
ALLOWED_MIME_TYPES = {
    'image/png', 'image/jpeg', 'application/pdf', 'text/plain', 'text/csv'
}

app.config['MAX_CONTENT_LENGTH'] = MAX_CONTENT_LENGTH
app.config['SECRET_KEY'] = os.getenv("SECRET_KEY")

def is_allowed_file(file):
    """Validates file extension and MIME type using python-magic."""
    if not file.filename or '.' not in file.filename:
        return False
    
    ext = file.filename.rsplit('.', 1)[1].lower()
    if ext not in ALLOWED_EXTENSIONS:
        return False
    
    # Read the start of the file for MIME type detection
    header = file.read(2048)
    file.seek(0)
    mime_type = magic.from_buffer(header, mime=True)
    
    return mime_type in ALLOWED_MIME_TYPES

def is_safe_path(basedir, path):
    """Resolves the real path and ensures it is under the base directory."""
    abs_basedir = os.path.abspath(basedir)
    abs_path = os.path.abspath(path)
    return os.path.commonpath([abs_basedir, abs_path]) == abs_basedir

def is_valid_destination_structure(dest_path):
    """Limits directory creation to prevent resource exhaustion and deep nesting."""
    if not dest_path or dest_path in ('.', './'):
        return True
    
    # Normalize path and check against illegal characters
    normalized = os.path.normpath(dest_path)
    if normalized.startswith(os.sep) or '..' in normalized or normalized.startswith('..'):
        return False
        
    parts = [p for p in normalized.split(os.sep) if p]
    # Limit nesting depth to 2 levels
    if len(parts) > 2:
        return False
        
    # Only allow alphanumeric characters and underscores in directory names
    for part in parts:
        if not part or not all(c.isalnum() or c == '_' for c in part):
            return False
    return True

@app.route('/upload', methods=['POST'])
@token_required
def upload_file(current_user):
    if 'file' not in request.files:
        return jsonify({"error": "No file part"}), 400
    
    file = request.files['file']
    destination_path = request.form.get('destination_path', '.')

    if file.filename == '':
        return jsonify({"error": "No selected file"}), 400

    # Validate file extension and MIME type
    if not is_allowed_file(file):
        return jsonify({"error": "File type or extension not allowed"}), 400

    # Validate the destination path structure to prevent arbitrary directory creation
    if not is_valid_destination_structure(destination_path):
        return jsonify({"error": "Invalid destination directory structure"}), 400

    # Sanitize filename
    filename = secure_filename(file.filename)
    
    # Fix: Enforce user isolation to prevent IDOR and unauthorized file overwrites
    # Use user ID to scope the storage path
    user_id = str(getattr(current_user, 'id', current_user))
    user_id_safe = "".join([c for c in user_id if c.isalnum() or c in ('-', '_')])
    
    if not user_id_safe:
        return jsonify({"error": "Invalid user identity"}), 403

    # Define user-specific base directory
    user_base_dir = os.path.abspath(os.path.join(UPLOAD_BASE_DIR, user_id_safe))
    
    # Construct target directory and final file path within isolated user folder
    target_directory = os.path.abspath(os.path.join(user_base_dir, destination_path))
    final_file_path = os.path.join(target_directory, filename)

    # Enforce directory traversal protection scoped to the user's directory
    if not is_safe_path(user_base_dir, final_file_path):
        return jsonify({"error": "Invalid destination path"}), 403

    try:
        # Create directories only if they pass validation
        if not os.path.exists(target_directory):
            os.makedirs(target_directory, mode=0o755, exist_ok=True)
            
        file.save(final_file_path)
        
        # Set restrictive permissions: Read/Write for owner, Read for others
        os.chmod(final_file_path, 0o644)
        
        return jsonify({
            "message": "File uploaded successfully", 
            "path": os.path.join(user_id_safe, destination_path, filename)
        }), 201
    except Exception:
        # Log error internally and return generic response to avoid path disclosure
        return jsonify({"error": "An error occurred during file save"}), 500

if __name__ == '__main__':
    # Ensure base directory exists with restricted permissions
    os.makedirs(UPLOAD_BASE_DIR, mode=0o755, exist_ok=True)
    # Explicitly disable debug mode for production security
    app.run(debug=False)