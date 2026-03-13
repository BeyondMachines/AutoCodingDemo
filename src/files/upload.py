import os
from flask import Flask, request, jsonify
from werkzeug.utils import secure_filename

app = Flask(__name__)

# Configuration from environment variables
UPLOAD_BASE_DIR = os.path.abspath(os.getenv("UPLOAD_BASE_DIR", "/tmp/uploads"))
MAX_CONTENT_LENGTH = int(os.getenv("MAX_CONTENT_LENGTH", 16 * 1024 * 1024))  # Default 16MB

app.config['MAX_CONTENT_LENGTH'] = MAX_CONTENT_LENGTH

def is_safe_path(basedir, path, follow_symlinks=True):
    # Resolves the real path and ensures it is under the base directory
    if follow_symlinks:
        matchpath = os.path.realpath(path)
    else:
        matchpath = os.path.abspath(path)
    return os.path.commonpath([os.path.realpath(basedir), matchpath]) == os.path.realpath(basedir)

@app.route('/upload', methods=['POST'])
def upload_file():
    if 'file' not in request.files:
        return jsonify({"error": "No file part"}), 400
    
    file = request.files['file']
    destination_path = request.form.get('destination_path', '.')

    if file.filename == '':
        return jsonify({"error": "No selected file"}), 400

    if not destination_path:
        return jsonify({"error": "Invalid destination path"}), 400

    # Sanitize the filename
    filename = secure_filename(file.filename)
    
    # Construct the potential target directory path
    # We join UPLOAD_BASE_DIR with the user-provided destination_path
    target_directory = os.path.join(UPLOAD_BASE_DIR, destination_path)
    
    # Construct the full final file path
    final_file_path = os.path.join(target_directory, filename)

    # Validate against Directory Traversal
    # Ensure the final resolved path is still within UPLOAD_BASE_DIR
    if not is_safe_path(UPLOAD_BASE_DIR, final_file_path):
        return jsonify({"error": "Invalid destination path"}), 403

    try:
        # Create directories if they don't exist
        if not os.path.exists(target_directory):
            os.makedirs(target_directory, mode=0o755, exist_ok=True)
            
        file.save(final_file_path)
        return jsonify({"message": "File uploaded successfully", "path": destination_path}), 201
    except Exception as e:
        # Log the exception in a production environment
        return jsonify({"error": "An error occurred during file save"}), 500

if __name__ == '__main__':
    # Ensure base directory exists
    os.makedirs(UPLOAD_BASE_DIR, mode=0o755, exist_ok=True)
    # Production deployments should use a WSGI server like Gunicorn
    app.run(debug=False)