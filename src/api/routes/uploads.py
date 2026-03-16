import os
from typing import Dict
from fastapi import APIRouter, UploadFile, File, HTTPException, status, Depends
import magic

from src.config import settings
from src.services.storage_service import StorageService
from src.utils.image_utils import process_image

router = APIRouter(prefix="/upload", tags=["uploads"])

# Security Constants from environment-bound settings
MAX_FILE_SIZE = settings.UPLOAD_MAX_SIZE_BYTES  # Default e.g., 5242880 (5MB)
ALLOWED_MIME_TYPES = settings.ALLOWED_MIME_TYPES  # e.g., ["image/jpeg", "image/png", "image/webp"]
ALLOWED_EXTENSIONS = settings.ALLOWED_EXTENSIONS  # e.g., {"jpg", "jpeg", "png", "webp"}

@router.post("/", status_code=status.HTTP_201_CREATED)
async def upload_image(
    file: UploadFile = File(...),
    storage_service: StorageService = Depends()
) -> Dict[str, str]:
    """
    Securely handles multipart/form-data image uploads.
    Orchestrates validation, image processing (sanitization), and storage.
    """
    
    # 1. Validate Filename and Extension
    if not file.filename:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Filename is missing."
        )

    extension = os.path.splitext(file.filename)[1].lower().lstrip(".")
    if extension not in ALLOWED_EXTENSIONS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Extension .{extension} is not permitted."
        )

    # 2. Read content for size and MIME validation
    # For production safety, we read into memory only after size check if possible,
    # but for magic byte check we need the header.
    try:
        content = await file.read()
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Could not read file content."
        )

    # 3. Validate File Size
    if len(content) > MAX_FILE_SIZE:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"File exceeds maximum allowed size of {MAX_FILE_SIZE} bytes."
        )

    # 4. Content Validation (Magic Bytes)
    # Prevents extension spoofing attacks
    mime_type = magic.from_buffer(content, mime=True)
    if mime_type not in ALLOWED_MIME_TYPES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid file type. Content does not match allowed image formats."
        )

    try:
        # 5. Image Processing
        # Utility should handle stripping EXIF data, resizing, and re-encoding
        # to neutralize potential malicious payloads in metadata or polyglot files.
        processed_data = process_image(content)

        # 6. Persistence
        # Storage service handles secure path generation (UUIDs) to prevent path traversal
        result = await storage_service.save(
            data=processed_data,
            original_filename=file.filename,
            mime_type=mime_type
        )

        return {
            "status": "success",
            "file_id": result.get("id"),
            "url": result.get("url")
        }

    except ValueError as ve:
        # Handle validation errors from the image utility (e.g., corrupt data)
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(ve)
        )
    except Exception as e:
        # Generic error for client, detailed log for internal monitoring
        # logger.error(f"Upload processing failed: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="An error occurred during file processing."
        )
    finally:
        await file.close()