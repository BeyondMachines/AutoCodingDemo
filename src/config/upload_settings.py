import os
from typing import Set
from pydantic import BaseModel, Field
from pydantic_settings import BaseSettings, SettingsConfigDict

class UploadSettings(BaseSettings):
    """
    Configuration for file uploads.
    Values are loaded from environment variables with the prefix 'APP_UPLOAD_'.
    Example: APP_UPLOAD_MAX_FILE_SIZE=20971520
    """
    model_config = SettingsConfigDict(
        env_prefix="APP_UPLOAD_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore"
    )

    # Directory where files will be stored. Defaults to 'uploads' in the current working directory.
    # Production environments should override this via APP_UPLOAD_DIRECTORY.
    DIRECTORY: str = Field(default="uploads")

    # Maximum file size in bytes. Default is 10MB (10 * 1024 * 1024).
    MAX_FILE_SIZE: int = Field(default=10485760)

    # Allowed MIME types to prevent execution of malicious scripts (e.g., HTML, JS, PHP).
    ALLOWED_MIME_TYPES: Set[str] = Field(
        default={
            "image/jpeg",
            "image/png",
            "image/webp",
            "image/gif",
            "application/pdf",
            "application/zip",
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
        }
    )

class FileUploadResponse(BaseModel):
    """
    Standardized response schema for successful file uploads.
    Ensures consistent API output and validation.
    """
    file_id: str = Field(..., description="The unique UUID assigned to the uploaded file")
    filename: str = Field(..., description="The sanitized name of the file")
    mime_type: str = Field(..., description="The validated MIME type of the file")
    size_bytes: int = Field(..., description="The size of the file in bytes")
    checksum_sha256: str = Field(..., description="SHA-256 hash of the file content for integrity verification")
    upload_timestamp: str = Field(..., description="ISO 8601 formatted timestamp of the upload")

# Instantiate settings for use across the application
upload_config = UploadSettings()

# Ensure the upload directory exists upon module initialization (safe for production containers)
if not os.path.exists(upload_config.DIRECTORY):
    os.makedirs(upload_config.DIRECTORY, mode=0o755, exist_ok=True)