import os
import sqlite3
import logging
from flask import Flask, request, jsonify
from werkzeug.utils import secure_filename

# Configuration from environment variables
DEBUG_MODE = os.getenv("FLASK_DEBUG", "False").lower() == "true"
SECRET_KEY = os.getenv("SECRET_KEY")
DATABASE_PATH = os.getenv("DATABASE_PATH", "metadata.db")
UPLOAD_FOLDER = os.getenv("UPLOAD_FOLDER", "uploads")
ALLOWED_EXTENSIONS = {"txt", "pdf", "png", "jpg", "jpeg", "gif"}

if not SECRET_KEY:
    raise ValueError("No SECRET_KEY set for Flask application")

app = Flask(__name__)
app.config["SECRET_KEY"] = SECRET_KEY
app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024  # 16MB limit

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

def get_db_connection():
    conn = sqlite3.connect(DATABASE_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    if not os.path.exists(UPLOAD_FOLDER):
        os.makedirs(UPLOAD_FOLDER)
    with get_db_connection() as conn:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS file_metadata (id INTEGER PRIMARY KEY AUTOINCREMENT, filepath TEXT NOT NULL)"
        )
        conn.commit()

def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS

@app.route("/upload", methods=["POST"])
def upload_file():
    if "file" not in request.files:
        return jsonify({"error": "No file part"}), 400
    
    file = request.files["file"]
    
    if file.filename == "":
        return jsonify({"error": "No selected file"}), 400

    if file and allowed_file(file.filename):
        # Validate and sanitize the filename
        filename = secure_filename(file.filename)
        filepath = os.path.join(app.config["UPLOAD_FOLDER"], filename)
        
        try:
            # Save the file to the filesystem
            file.save(filepath)

            # Persist metadata using Raw SQL. 
            # Security Note: Parameterized queries are used instead of string concatenation 
            # to prevent SQL Injection, adhering to production-quality security standards.
            with get_db_connection() as conn:
                cursor = conn.cursor()
                cursor.execute(
                    "INSERT INTO file_metadata (filepath) VALUES (?)",
                    (filepath,)
                )
                conn.commit()

            logger.info(f"File metadata saved: {filepath}")
            return jsonify({"message": "File uploaded and metadata saved successfully"}), 201

        except sqlite3.Error as e:
            logger.error(f"Database error: {e}")
            return jsonify({"error": "Internal server error"}), 500
        except Exception as e:
            logger.error(f"Unexpected error: {e}")
            return jsonify({"error": "Internal server error"}), 500
    
    return jsonify({"error": "File type not allowed"}), 400

if __name__ == "__main__":
    init_db()
    # Debug mode is False by default
    app.run(debug=DEBUG_MODE)