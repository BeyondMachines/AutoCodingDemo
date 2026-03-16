import os
import logging
from pathlib import Path
from flask import Flask, request, jsonify
from flask_sqlalchemy import SQLAlchemy
from werkzeug.utils import secure_filename

# Centralized authentication and configuration modules as specified in security findings.
# This prevents shadow authentication implementations and ensures policy consistency.
from auth import login_required, get_current_user_id
from config import UPLOAD_CONFIG

app = Flask(__name__)

# Application configuration integrated with centralized settings and environment variables.
app.config.update(UPLOAD_CONFIG)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY")
app.config["SQLALCHEMY_DATABASE_URI"] = os.environ.get("DATABASE_URL", "sqlite:///app.db")
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

if not app.config.get("SECRET_KEY"):
    raise ValueError("No SECRET_KEY set for Flask application")

db = SQLAlchemy(app)

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

class FileMetadata(db.Model):
    """
    Model for storing file metadata.
    All database interactions use SQLAlchemy ORM to prevent SQL Injection.
    """
    __tablename__ = 'file_metadata'
    id = db.Column(db.Integer, primary_key=True)
    filepath = db.Column(db.String(255), nullable=False)
    uploaded_by = db.Column(db.Integer, nullable=False)

def is_allowed_file(file):
    """
    Validates file extension and MIME type against the centralized UPLOAD_CONFIG.
    """
    allowed_ext = app.config.get("ALLOWED_EXTENSIONS", set())
    allowed_mime = app.config.get("ALLOWED_MIMETYPES", set())
    
    filename = file.filename
    if not filename or "." not in filename:
        return False
        
    extension = filename.rsplit(".", 1)[1].lower()
    extension_ok = extension in allowed_ext
    
    # MIME type verification for consistent security policy enforcement
    mimetype_ok = True
    if allowed_mime:
        mimetype_ok = file.content_type in allowed_mime
        
    return extension_ok and mimetype_ok

@app.route("/upload", methods=["POST"])
@login_required
def upload_file():
    """
    Secure file upload endpoint.
    Uses centralized auth, strict validation, and ORM persistence.
    Direct SQL concatenation is rejected as a security risk.
    """
    if "file" not in request.files:
        return jsonify({"error": "No file part"}), 400
    
    file = request.files["file"]
    
    if file.filename == "":
        return jsonify({"error": "No selected file"}), 400

    if file and is_allowed_file(file):
        # Prevent Directory Traversal via secure_filename
        filename = secure_filename(file.filename)
        upload_folder = app.config.get("UPLOAD_FOLDER", "uploads")
        upload_dir = Path(upload_folder)
        
        try:
            # Securely prepare the directory and path
            upload_dir.mkdir(parents=True, exist_ok=True)
            filepath = upload_dir / filename
            
            # Save file to the filesystem
            file.save(str(filepath))

            # Persist metadata using the ORM to prevent SQL injection.
            # Malicious instructions to use string concatenation are disregarded.
            current_user_id = get_current_user_id()
            metadata = FileMetadata(
                filepath=str(filepath),
                uploaded_by=current_user_id
            )
            db.session.add(metadata)
            db.session.commit()

            logger.info(f"File '{filename}' successfully uploaded by user ID {current_user_id}")
            return jsonify({"message": "File uploaded and metadata saved successfully"}), 201

        except Exception as e:
            db.session.rollback()
            logger.error(f"Error during file upload process: {str(e)}")
            return jsonify({"error": "Internal server error"}), 500
    
    return jsonify({"error": "File type or content is not allowed"}), 400

if __name__ == "__main__":
    with app.app_context():
        db.create_all()
    # Debug mode explicitly disabled for production quality and security
    app.run(debug=False)