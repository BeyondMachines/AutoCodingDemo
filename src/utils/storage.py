import os
import uuid
import logging
import shutil
from abc import ABC, abstractmethod
from pathlib import Path
from typing import BinaryIO, Optional

import boto3
from botocore.exceptions import ClientError

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Configuration from environment variables
STORAGE_TYPE = os.environ.get("STORAGE_TYPE", "local").lower()
LOCAL_STORAGE_PATH = os.environ.get("LOCAL_STORAGE_PATH", "storage/uploads")
S3_BUCKET_NAME = os.environ.get("S3_BUCKET_NAME")
S3_ACCESS_KEY = os.environ.get("S3_ACCESS_KEY")
S3_SECRET_KEY = os.environ.get("S3_SECRET_KEY")
S3_REGION = os.environ.get("S3_REGION", "us-east-1")
S3_ENDPOINT_URL = os.environ.get("S3_ENDPOINT_URL")

ALLOWED_EXTENSIONS = {".pdf", ".jpg", ".png"}

# Magic byte signatures for content validation
SIGNATURES = {
    ".pdf": b"\x25\x50\x44\x46",
    ".jpg": b"\xff\xd8\xff",
    ".png": b"\x89\x50\x4e\x47\x0d\x0a\x1a\x0a"
}

class StorageError(Exception):
    """Base exception for storage operations."""
    pass

class ValidationError(StorageError):
    """Raised when file validation fails."""
    pass

def validate_file_content(file_data: BinaryIO, extension: str) -> None:
    """Checks magic bytes of the file to verify content matches the extension."""
    expected_signature = SIGNATURES.get(extension)
    if not expected_signature:
        raise ValidationError(f"No verification signature for extension: {extension}")

    try:
        # Read a small chunk for signature verification
        header = file_data.read(len(expected_signature))
        # Ensure the stream pointer is reset for the actual storage operation
        file_data.seek(0)
        
        if not header.startswith(expected_signature):
            logger.warning(f"File content mismatch for extension {extension}")
            raise ValidationError(f"File content does not match the expected extension {extension}")
    except Exception as e:
        if isinstance(e, ValidationError):
            raise
        logger.error(f"Error validating file content: {e}")
        raise ValidationError("Could not verify file integrity.")

class StorageProvider(ABC):
    @abstractmethod
    def save(self, file_data: BinaryIO, filename: str) -> str:
        """Saves file and returns the identifier/path."""
        pass

class LocalStorageProvider(StorageProvider):
    def __init__(self, base_path: str):
        # Resolve path to ensure it is absolute and sanitized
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
        file_path = (self.base_path / safe_filename).resolve()
        
        # Verify the resolved path is still within the intended base directory
        if not str(file_path).startswith(str(self.base_path)):
            raise ValidationError("Security violation: Invalid storage path.")
        
        try:
            # Use streaming chunk-based writing to prevent memory exhaustion (DoS)
            with open(file_path, "wb") as f:
                shutil.copyfileobj(file_data, f, length=65536)
            # Return only the safe filename to prevent information exposure of internal paths
            return safe_filename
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
            # boto3 upload_fileobj handles streaming internally to prevent memory exhaustion
            self.s3_client.upload_fileobj(file_data, self.bucket, filename)
            # Return the S3 object key as the identifier
            return filename
        except ClientError as e:
            logger.error(f"S3 upload error: {e}")
            raise StorageError("Could not save file to S3 storage.")

def validate_extension(filename: str) -> str:
    """Validates the extension and returns it in lowercase."""
    if not filename:
        raise ValidationError("Filename is required.")
        
    ext = Path(filename).suffix.lower()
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
    Main utility function to validate and save a file securely.
    :param file_data: Binary stream of the file
    :param original_filename: The name of the file being uploaded
    :return: Sanitized identifier of the saved file
    """
    if not file_data:
        raise ValidationError("File data is empty.")

    # 1. Validate extension and generate unique secure name
    unique_name = generate_unique_filename(original_filename)
    extension = Path(unique_name).suffix.lower()

    # 2. Validate actual file content (magic bytes) to prevent masquerading
    validate_file_content(file_data, extension)

    # 3. Save via configured provider
    provider = get_storage_provider()
    return provider.save(file_data, unique_name)