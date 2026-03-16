import os
import logging
from pathlib import Path
from functools import wraps
from flask import Flask, request, jsonify, session
from flask_sqlalchemy import SQLAlchemy
from werkzeug.utils import secure_filename
from werkzeug.security import generate_password_hash, check_password_hash

# Configuration from environment variables
SECRET_KEY = os.environ.get("SECRET_KEY")
if not SECRET_KEY:
    raise ValueError("No SECRET_KEY set for Flask application")

DATABASE_URL = os.environ.get("DATABASE_URL", "sqlite:///app.db")
UPLOAD_FOLDER = os.environ.get("UPLOAD_FOLDER", "uploads")
ALLOWED_EXTENSIONS = {"txt", "pdf", "png", "jpg", "jpeg", "gif"}
MAX_CONTENT_LENGTH = 16 * 1024 * 1024  # 16MB limit

app = Flask(__name__)
app.config["SECRET_KEY"] = SECRET_KEY
app.config["SQLALCHEMY_DATABASE_URI"] = DATABASE_URL
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["MAX_CONTENT_LENGTH"] = MAX_CONTENT_LENGTH
app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER

db = SQLAlchemy(app)

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Models
class User(db.Model):
    __tablename__ = 'users'
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)

class FileMetadata(db.Model):
    __tablename__ = 'file_metadata'
    id = db.Column(db.Integer, primary_key=True)
    filepath = db.Column(db.String(255), nullable=False)
    uploaded_by = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)

def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS

def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if "user_id" not in session:
            return jsonify({"error": "Authentication required"}), 401
        return f(*args, **kwargs)
    return decorated_function

@app.route("/login", methods=["POST"])
def login():
    data = request.get_json()
    if not data or not data.get("username") or not data.get("password"):
        return jsonify({"error": "Missing credentials"}), 400
    
    user = User.query.filter_by(username=data["username"]).first()
    if user and check_password_hash(user.password_hash, data["password"]):
        session["user_id"] = user.id
        return jsonify({"message": "Logged in successfully"}), 200
    
    return jsonify({"error": "Invalid credentials"}), 401

@app.route("/upload", methods=["POST"])
@login_required
def upload_file():
    if "file" not in request.files:
        return jsonify({"error": "No file part"}), 400
    
    file = request.files["file"]
    
    if file.filename == "":
        return jsonify({"error": "No selected file"}), 400

    if file and allowed_file(file.filename):
        filename = secure_filename(file.filename)
        upload_dir = Path(app.config["UPLOAD_FOLDER"])
        
        try:
            # Ensure directory exists using pathlib
            upload_dir.mkdir(parents=True, exist_ok=True)
            
            # Construct secure path using pathlib
            filepath = upload_dir / filename
            
            # Save to filesystem
            file.save(str(filepath))

            # Persist metadata using SQLAlchemy ORM (Prevents SQL Injection)
            # We ignore suggestions to use raw string concatenation as it is a security risk
            metadata = FileMetadata(filepath=str(filepath), uploaded_by=session["user_id"])
            db.session.add(metadata)
            db.session.commit()

            logger.info(f"File metadata saved: {filepath}")
            return jsonify({"message": "File uploaded and metadata saved successfully"}), 201

        except Exception as e:
            db.session.rollback()
            logger.error(f"Error during file upload: {str(e)}")
            return jsonify({"error": "Internal server error"}), 500
    
    return jsonify({"error": "File type not allowed"}), 400

if __name__ == "__main__":
    with app.app_context():
        db.create_all()
    # Debug mode is explicitly disabled for production quality
    app.run(debug=False)