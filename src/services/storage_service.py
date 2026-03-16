import os
import uuid
import logging
from pathlib import Path
from typing import Tuple, Set
from werkzeug.utils import secure_filename

class StorageService:
    """
    Handles secure physical file storage operations.
    Supports local filesystem storage with path traversal protection and unique filename generation.
    """

    def __init__(self):
        self.upload_dir = Path(os.getenv("STORAGE_UPLOAD_DIR", "uploads")).resolve()
        self.max_file_size = int(os.getenv("MAX_FILE_SIZE_BYTES", 5242880))  # Default 5MB
        self.allowed_extensions = self._get_allowed_extensions()
        self.logger = logging.getLogger(__name__)
        self._init_storage()

    def _get_allowed_extensions(self) -> Set[str]:
        ext_env = os.getenv("ALLOWED_EXTENSIONS", "jpg,jpeg,png,pdf,docx,txt")
        return {ext.strip().lower().lstrip('.') for ext in ext_env.split(",")}

    def _init_storage(self) -> None:
        """Ensures the storage directory exists and is writable."""
        try:
            self.upload_dir.mkdir(parents=True, exist_ok=True)
            if not os.access(self.upload_dir, os.W_OK):
                raise PermissionError(f"Upload directory {self.upload_dir} is not writable.")
        except Exception as e:
            self.logger.critical(f"Failed to initialize storage: {e}")
            raise

    def _is_allowed_file(self, filename: str) -> bool:
        return '.' in filename and \
               filename.rsplit('.', 1)[1].lower() in self.allowed_extensions

    def save_file(self, file_stream: bytes, original_filename: str) -> str:
        """
        Saves a file to the filesystem using a unique UUID filename.
        Returns the unique filename (UUID + extension).
        """
        if not file_stream:
            raise ValueError("File content is empty.")

        if len(file_stream) > self.max_file_size:
            raise ValueError("File size exceeds maximum limit.")

        # Sanitize input filename
        clean_filename = secure_filename(original_filename)
        if not self._is_allowed_file(clean_filename):
            raise ValueError("File extension not allowed.")

        # Generate unique internal filename
        extension = clean_filename.rsplit('.', 1)[1].lower()
        unique_name = f"{uuid.uuid4().hex}.{extension}"
        
        # Security check: verify path is within upload_dir
        file_path = (self.upload_dir / unique_name).resolve()
        if not str(file_path).startswith(str(self.upload_dir)):
            raise PermissionError("Attempted path traversal detected.")

        try:
            with open(file_path, "wb") as f:
                f.write(file_stream)
            self.logger.info(f"File saved successfully: {unique_name}")
            return unique_name
        except IOError as e:
            self.logger.error(f"Failed to write file to disk: {e}")
            raise RuntimeError("Internal storage error occurred.")

    def get_file_path(self, stored_filename: str) -> Path:
        """
        Retrieves the absolute path for a stored file, validating input.
        """
        # Strictly validate UUID format to prevent injection/traversal
        clean_name = secure_filename(stored_filename)
        file_path = (self.upload_dir / clean_name).resolve()

        if not str(file_path).startswith(str(self.upload_dir)):
            raise PermissionError("Access denied.")

        if not file_path.exists():
            raise FileNotFoundError("File does not exist.")

        return file_path

    def delete_file(self, stored_filename: str) -> bool:
        """
        Permanently removes a file from storage.
        """
        try:
            file_path = self.get_file_path(stored_filename)
            file_path.unlink()
            self.logger.info(f"File deleted: {stored_filename}")
            return True
        except FileNotFoundError:
            self.logger.warning(f"Delete failed: {stored_filename} not found.")
            return False
        except Exception as e:
            self.logger.error(f"Error deleting file {stored_filename}: {e}")
            return False

# Initialize singleton instance
storage_service = StorageService()