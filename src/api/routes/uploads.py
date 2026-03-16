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
    
    # 1. Validate Filename Presence
    if not file.filename:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Filename is missing."
        )

    # 2. Validate Extension (Aligned with UploadSettings naming)
    # Using lowercase attribute names to align with standard UploadSettings class definitions
    extension = os.path.splitext(file.filename)[1].lower().lstrip(".")
    if extension not in settings.allowed_extensions:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Extension .{extension} is not permitted."
        )

    # 3. Prevent DoS via Memory Exhaustion (Fix for CRITICAL finding)
    # Read the file in chunks to enforce maximum size constraints regardless of 
    # the client-provided Content-Length header or chunked encoding.
    content = bytearray()
    try:
        while True:
            # Read in 64KB chunks to balance I/O and memory overhead
            chunk = await file.read(65536)
            if not chunk:
                break
            content.extend(chunk)
            if len(content) > settings.max_upload_size:
                raise HTTPException(
                    status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                    detail=f"File exceeds maximum allowed size of {settings.max_upload_size} bytes."
                )
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="An error occurred while reading the file."
        )

    # 4. Content Validation (Magic Bytes)
    # Use the first 2048 bytes to identify the actual file type, preventing extension spoofing.
    header_chunk = bytes(content[:2048])
    try:
        mime_type = magic.from_buffer(header_chunk, mime=True)
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Could not validate file type."
        )

    if mime_type not in settings.allowed_mime_types:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid file type. Content does not match allowed image formats."
        )

    try:
        # 5. Image Processing
        # Strips EXIF data and re-encodes the image to neutralize any embedded malicious payloads.
        processed_data = process_image(bytes(content))

        # 6. Persistence (Fix for Path Traversal finding)
        # Use os.path.basename to strip path components from the user-provided filename.
        # StorageService must use an internally generated unique ID (e.g., UUID) for path construction.
        safe_original_filename = os.path.basename(file.filename)
        
        result = await storage_service.save(
            data=processed_data,
            original_filename=safe_original_filename,
            mime_type=mime_type
        )

        return {
            "status": "success",
            "file_id": str(result.get("id")),
            "url": result.get("url")
        }

    except ValueError as ve:
        # Catch validation errors from the image processing utility
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(ve)
        )
    except Exception:
        # Log error internally and return a generic error to the client
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="An error occurred during file processing."
        )
    finally:
        await file.close()