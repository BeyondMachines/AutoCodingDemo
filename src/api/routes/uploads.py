import os
import magic
import tempfile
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
    
    Fixes include:
    - Configuration attribute alignment (MAX_FILE_SIZE, ALLOWED_MIME_TYPES, ALLOWED_EXTENSIONS).
    - Prevention of DoS via streaming to a temporary file with strict size enforcement.
    - Path traversal protection using filename basenames.
    """
    
    # 1. Validate Filename Presence
    if not file.filename:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Filename is missing."
        )

    # 2. Path Traversal & Extension Validation
    # Use os.path.basename to strip path components from the user-provided filename
    safe_filename = os.path.basename(file.filename)
    extension = os.path.splitext(safe_filename)[1].lower().lstrip(".")
    
    # ALLOWED_EXTENSIONS must be defined in the configuration
    if extension not in settings.ALLOWED_EXTENSIONS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Extension .{extension} is not permitted."
        )

    # 3. Content Validation (Magic Bytes)
    # Peek at the first 2048 bytes for MIME type verification to prevent extension spoofing
    header_chunk = await file.read(2048)
    try:
        mime_type = magic.from_buffer(header_chunk, mime=True)
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Could not validate file type."
        )

    if mime_type not in settings.ALLOWED_MIME_TYPES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid file type. Content does not match allowed image formats."
        )

    # 4. Stream to Temporary File with Size Enforcement (Fix for Memory DoS)
    # Reset file pointer after reading the header
    await file.seek(0)
    
    # Use a SpooledTemporaryFile to handle content efficiently. 
    # Spools to disk if size exceeds max_size to prevent memory exhaustion.
    with tempfile.SpooledTemporaryFile(max_size=settings.MAX_FILE_SIZE) as tmp:
        total_size = 0
        while True:
            # Read in 64KB chunks to balance I/O performance and memory overhead
            chunk = await file.read(65536)
            if not chunk:
                break
            total_size += len(chunk)
            if total_size > settings.MAX_FILE_SIZE:
                raise HTTPException(
                    status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                    detail=f"File exceeds maximum allowed size of {settings.MAX_FILE_SIZE} bytes."
                )
            tmp.write(chunk)
        
        # Ensure we read the written content for processing
        tmp.seek(0)
        file_content = tmp.read()

    try:
        # 5. Image Processing
        # Strips EXIF data and re-encodes the image to neutralize embedded malicious payloads
        processed_data = process_image(file_content)

        # 6. Persistence
        # StorageService is responsible for generating internal unique IDs for file naming
        result = await storage_service.save(
            data=processed_data,
            original_filename=safe_filename,
            mime_type=mime_type
        )

        return {
            "status": "success",
            "file_id": str(result.get("id")),
            "url": result.get("url")
        }

    except ValueError as ve:
        # Catch specific validation errors from the image processing utility
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(ve)
        )
    except Exception:
        # Avoid leaking internal system details on processing failure
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="An error occurred during file processing."
        )
    finally:
        await file.close()