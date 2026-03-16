import os
import uuid
from flask import Flask, request, jsonify
from werkzeug.utils import secure_filename
from PIL import Image, UnidentifiedImageError

app = Flask(__name__)

# Configuration from environment variables
app.config['UPLOAD_FOLDER'] = os.getenv('UPLOAD_FOLDER', 'uploads')
app.config['MAX_CONTENT_LENGTH'] = int(os.getenv('MAX_CONTENT_LENGTH', 5 * 1024 * 1024))  # Default 5MB
ALLOWED_EXTENSIONS = {'png', 'jpg', 'jpeg', 'gif', 'webp'}
TARGET_WIDTH = int(os.getenv('TARGET_WIDTH', 800))
TARGET_HEIGHT = int(os.getenv('TARGET_HEIGHT', 800))

# Security: Set Pillow pixel limit to prevent decompression bombs
Image.MAX_IMAGE_PIXELS = 10000000  # 10MP limit

# Ensure upload directory exists
os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)

def allowed_file(filename):
    return '.' in filename and \
           filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

@app.route('/upload', methods=['POST'])
def upload_image():
    if 'image' not in request.files:
        return jsonify({"error": "No file part"}), 400
    
    file = request.files['image']
    
    if file.filename == '':
        return jsonify({"error": "No selected file"}), 400

    if not allowed_file(file.filename):
        return jsonify({"error": "File type not allowed"}), 400

    try:
        # Secure the filename and generate a unique ID to prevent collisions/overwrites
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
        img.thumbnail((TARGET_WIDTH, TARGET_HEIGHT), Image.Resampling.LANCZOS)

        # Handle RGBA to RGB conversion for JPEGs if necessary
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
        # In production, log the exception e
        return jsonify({"error": "An internal error occurred"}), 500

if __name__ == '__main__':
    # Debug mode is False by default
    host = os.getenv('HOST', '0.0.0.0')
    port = int(os.getenv('PORT', 5000))
    app.run(host=host, port=port, debug=False)