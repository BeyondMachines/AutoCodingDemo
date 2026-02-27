import os
import uuid
import logging
from abc import ABC, abstractmethod
from pathlib import Path
from typing import BinaryIO, Optional

import boto3
from botocore.exceptions import ClientError

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Configuration from environment variables
STORAGE_TYPE = os.getenv("STORAGE_TYPE", "local").lower()
LOCAL_STORAGE_PATH = os.getenv("LOCAL_STORAGE_PATH", "storage/uploads")
S3_BUCKET_NAME = os.getenv("S3_BUCKET_NAME")
S3_ACCESS_KEY = os.getenv("S3_ACCESS_KEY")
S3_SECRET_KEY = os.getenv("S3_SECRET_KEY")
S3_REGION = os.getenv("S3_REGION", "us-east-1")
S3_ENDPOINT_URL = os.getenv("S3_ENDPOINT_URL")  # For S3-compatible storage like MinIO

ALLOWED_EXTENSIONS = {".pdf", ".jpg", ".png"}

class StorageError(Exception):
    """Base exception for storage operations."""
    pass

class ValidationError(StorageError):
    """Raised when file validation fails."""
    pass

class StorageProvider(ABC):
    @abstractmethod
    def save(self, file_data: BinaryIO, filename: str) -> str:
        """Saves file and returns the identifier/path."""
        pass

class LocalStorageProvider(StorageProvider):
    def __init__(self, base_path: str):
        self.base_path = Path(base_path).resolve()
        self._ensure_dir()

    def _ensure_dir(self):
        try:
            self.base_path.mkdir(parents=True, exist_ok=True)
        except OSError as e:
            logger.error(f"Could not create storage directory: {e}")
            raise StorageError("Storage system initialization failed.")

    def save(self, file_data: BinaryIO, filename: str) -> str:
        # Prevent path traversal by using only the basename
        safe_filename = os.path.basename(filename)
        file_path = self.base_path / safe_filename
        
        try:
            with open(file_path, "wb") as f:
                f.write(file_data.read())
            return str(file_path)
        except OSError as e:
            logger.error(f"Failed to save file locally: {e}")
            raise StorageError("Could not save file to disk.")

class S3StorageProvider(StorageProvider):
    def __init__(self):
        if not all([S3_BUCKET_NAME, S3_ACCESS_KEY, S3_SECRET_KEY]):
            raise StorageError("S3 credentials or bucket name not configured.")
        
        self.s3_client = boto3.client(
            "s3",
            aws_access_key_id=S3_ACCESS_KEY,
            aws_secret_access_key=S3_SECRET_KEY,
            region_name=S3_REGION,
            endpoint_url=S3_ENDPOINT_URL
        )
        self.bucket = S3_BUCKET_NAME

    def save(self, file_data: BinaryIO, filename: str) -> str:
        try:
            self.s3_client.upload_fileobj(file_data, self.bucket, filename)
            return f"s3://{self.bucket}/{filename}"
        except ClientError as e:
            logger.error(f"S3 upload error: {e}")
            raise StorageError("Could not save file to S3.")

def validate_extension(filename: str) -> str:
    """Validates the extension and returns it in lowercase."""
    _, ext = os.path.splitext(filename)
    ext = ext.lower()
    if ext not in ALLOWED_EXTENSIONS:
        raise ValidationError(f"Unsupported file extension: {ext}. Allowed: {ALLOWED_EXTENSIONS}")
    return ext

def generate_unique_filename(original_filename: str) -> str:
    """Generates a cryptographically secure unique filename."""
    extension = validate_extension(original_filename)
    unique_id = uuid.uuid4().hex
    return f"{unique_id}{extension}"

def get_storage_provider() -> StorageProvider:
    """Factory to get the configured storage provider."""
    if STORAGE_TYPE == "s3":
        return S3StorageProvider()
    return LocalStorageProvider(LOCAL_STORAGE_PATH)

def save_file(file_data: BinaryIO, original_filename: str) -> str:
    """
    Main utility function to validate and save a file.
    :param file_data: Binary stream of the file
    :param original_filename: The name of the file being uploaded
    :return: Path or identifier of the saved file
    """
    if not file_data:
        raise ValidationError("File data is empty.")

    unique_name = generate_unique_filename(original_filename)
    provider = get_storage_provider()
    
    return provider.save(file_data, unique_name)