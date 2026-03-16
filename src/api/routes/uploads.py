import os
import magic
from typing import Dict
from fastapi import APIRouter, UploadFile, File, HTTPException, status, Depends

from src.config import settings
from src.services.storage_service import StorageService
from src.utils.image_utils import process_image
from src.api.dependencies.auth import get_current_user

router = APIRouter(prefix="/upload", tags=["uploads"])

@router.post("/", status_code=status.HTTP_201_CREATED)
async def upload_image(
    file: UploadFile = File(...),
    storage_service: StorageService = Depends(),
    current_user: dict = Depends(get_current_user)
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
    if extension not in settings.ALLOWED_EXTENSIONS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Extension .{extension} is not permitted."
        )

    # 2. Prevent DoS via Memory Exhaustion: Validate File Size before reading into memory
    # UploadFile.size is populated by Starlette from the Content-Length or the spool size
    if file.size and file.size > settings.MAX_UPLOAD_SIZE:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"File exceeds maximum allowed size of {settings.MAX_UPLOAD_SIZE} bytes."
        )

    # 3. Content Validation (Magic Bytes)
    # Read only the header first to prevent extension spoofing without loading full content
    try:
        header_chunk = await file.read(2048)
        mime_type = magic.from_buffer(header_chunk, mime=True)
        # Reset file pointer to allow full reading later
        await file.seek(0)
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Could not read file header for validation."
        )

    if mime_type not in settings.ALLOWED_MIME_TYPES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid file type. Content does not match allowed image formats."
        )

    try:
        # 4. Final read and processing
        # Size has been verified, so reading into memory for processing is now safe
        content = await file.read()
        
        # 5. Image Processing
        # Utility strips EXIF data, resizes, and re-encodes to neutralize payloads
        processed_data = process_image(content)

        # 6. Persistence
        # Storage service handles secure path generation (e.g., UUIDs) to prevent path traversal
        result = await storage_service.save(
            data=processed_data,
            original_filename=file.filename,
            mime_type=mime_type
        )

        return {
            "status": "success",
            "file_id": str(result.get("id")),
            "url": result.get("url")
        }

    except ValueError as ve:
        # Handle validation errors from image processing (e.g., corrupt data)
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(ve)
        )
    except Exception:
        # Generic error for client, logs should be captured by middleware/central logger
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="An error occurred during file processing."
        )
    finally:
        await file.close()