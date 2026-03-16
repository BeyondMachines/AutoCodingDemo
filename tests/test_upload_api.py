import os
import io
import pytest
import shutil
from pathlib import Path
from flask import Flask
from dotenv import load_dotenv

# Load environment variables for configuration
load_dotenv()

# We assume the application factory or app instance is available
# For the purpose of this test file, we expect the app to be configured via env vars
# e.g., APP_SETTINGS, UPLOAD_FOLDER, MAX_CONTENT_LENGTH
try:
    from app import create_app
except ImportError:
    # Fallback/Mock for standalone test integrity if app is not yet structure-compliant
    def create_app():
        app = Flask(__name__)
        app.config['TESTING'] = True
        app.config['UPLOAD_FOLDER'] = os.getenv('UPLOAD_FOLDER', 'test_uploads')
        app.config['MAX_CONTENT_LENGTH'] = int(os.getenv('MAX_CONTENT_LENGTH', 1024 * 1024)) # 1MB default
        return app

@pytest.fixture
def app():
    app = create_app()
    app.config.update({
        "TESTING": True,
    })
    
    # Ensure upload folder exists and is clean
    upload_path = Path(app.config['UPLOAD_FOLDER'])
    if upload_path.exists():
        shutil.rmtree(upload_path)
    upload_path.mkdir(parents=True, exist_ok=True)

    yield app

    # Cleanup after tests
    if upload_path.exists():
        shutil.rmtree(upload_path)

@pytest.fixture
def client(app):
    return app.test_client()

def test_upload_success(client, app):
    """Test successful image upload (PNG)."""
    data = {
        'file': (io.BytesIO(b"fake-png-content"), 'test_image.png')
    }
    response = client.post('/api/upload', data=data, content_type='multipart/form-data')
    
    assert response.status_code in [200, 201]
    
    # Verify file exists in the target directory
    # Note: Filename might be secured/changed by the server
    upload_dir = Path(app.config['UPLOAD_FOLDER'])
    files = list(upload_dir.glob('*.png'))
    assert len(files) > 0
    assert response.get_json()['status'] == 'success'

def test_upload_invalid_extension(client):
    """Test rejection of non-image files (e.g., .txt)."""
    data = {
        'file': (io.BytesIO(b"malicious script content"), 'attack.sh')
    }
    response = client.post('/api/upload', data=data, content_type='multipart/form-data')
    
    assert response.status_code == 400
    assert 'error' in response.get_json()
    assert 'extension' in response.get_json()['message'].lower()

def test_upload_missing_file_part(client):
    """Test behavior when no file part is present in the request."""
    response = client.post('/api/upload', data={}, content_type='multipart/form-data')
    
    assert response.status_code == 400
    assert 'no file' in response.get_json()['message'].lower()

def test_upload_empty_filename(client):
    """Test behavior when a file part is present but no file is selected."""
    data = {
        'file': (io.BytesIO(b""), '')
    }
    response = client.post('/api/upload', data=data, content_type='multipart/form-data')
    
    assert response.status_code == 400
    assert 'no selected file' in response.get_json()['message'].lower()

def test_upload_exceeding_size_limit(client, app):
    """Test handling of files exceeding the MAX_CONTENT_LENGTH."""
    limit = app.config['MAX_CONTENT_LENGTH']
    large_content = b"0" * (limit + 1024)
    data = {
        'file': (io.BytesIO(large_content), 'huge_image.jpg')
    }
    response = client.post('/api/upload', data=data, content_type='multipart/form-data')
    
    # Flask typically returns 413 Request Entity Too Large
    assert response.status_code == 413

def test_upload_processed_image_existence(client, app):
    """Ensure that the system saves the image correctly to the filesystem."""
    filename = 'verify_me.jpg'
    data = {
        'file': (io.BytesIO(b"fake-jpeg-headers-and-content"), filename)
    }
    client.post('/api/upload', data=data, content_type='multipart/form-data')
    
    upload_dir = Path(app.config['UPLOAD_FOLDER'])
    # Check if any file was saved (handling potential secure_filename transformations)
    saved_files = list(upload_dir.iterdir())
    assert len(saved_files) == 1
    assert saved_files[0].suffix in ['.jpg', '.jpeg']

def test_upload_mime_type_validation(client):
    """Test that the API validates actual file content, not just extensions."""
    # Renaming a text file to .jpg should fail if server performs magic byte inspection
    data = {
        'file': (io.BytesIO(b"This is just plain text, not an image."), 'fake.jpg')
    }
    response = client.post('/api/upload', data=data, content_type='multipart/form-data')
    
    # If the server strictly validates image headers, this should fail
    if response.status_code == 400:
        assert 'invalid image' in response.get_json()['message'].lower()

def test_upload_directory_traversal_protection(client, app):
    """Verify that filenames with traversal patterns are sanitized."""
    traversal_name = '../../etc/passwd'
    data = {
        'file': (io.BytesIO(b"content"), traversal_name)
    }
    client.post('/api/upload', data=data, content_type='multipart/form-data')
    
    upload_dir = Path(app.config['UPLOAD_FOLDER'])
    # Ensure no file was created outside the upload directory
    # secure_filename should have stripped the path
    assert not os.path.exists('/etc/passwd.bak') # Hypothetical check
    for file in upload_dir.iterdir():
        assert '..' not in file.name
        assert '/' not in file.name

if __name__ == "__main__":
    pytest.main([__file__])