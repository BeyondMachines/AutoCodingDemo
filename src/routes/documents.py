import os
import uuid
import magic
from typing import List
from pathlib import Path
from uuid import UUID
from fastapi import APIRouter, Depends, HTTPException, UploadFile, File, status
from fastapi.responses import FileResponse
from pydantic import BaseModel
from sqlalchemy.orm import Session
from werkzeug.utils import secure_filename

# Import project-specific dependencies
from src.auth.dependencies import get_current_user
from src.database.session import get_db
from src.models.user import User
from src.models.document import Document

# Configuration from environment - Ensure absolute path for security checks
UPLOAD_DIR = os.path.abspath(os.getenv("DOCUMENT_UPLOAD_DIR", "./uploads"))
MAX_FILE_SIZE = int(os.getenv("MAX_DOCUMENT_SIZE_BYTES", "5242880"))  # Default 5MB
ALLOWED_EXTENSIONS = {".pdf", ".jpg", ".jpeg", ".png"}
ALLOWED_MIME_TYPES = {"application/pdf", "image/jpeg", "image/png"}

# Ensure upload directory exists with restricted permissions
os.makedirs(UPLOAD_DIR, mode=0o700, exist_ok=True)

router = APIRouter(prefix="/documents", tags=["documents"])

class DocumentMetadataSchema(BaseModel):
    id: str
    filename: str
    content_type: str
    size: int

    class Config:
        from_attributes = True

async def validate_file(file: UploadFile) -> str:
    """
    Validates file extension, size, and actual content MIME type.
    """
    # 1. Extension validation
    extension = Path(file.filename).suffix.lower()
    if extension not in ALLOWED_EXTENSIONS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unsupported file extension. Allowed: {', '.join(ALLOWED_EXTENSIONS)}"
        )
    
    # 2. Size validation
    file.file.seek(0, os.SEEK_END)
    file_size = file.file.tell()
    file.file.seek(0)
    
    if file_size > MAX_FILE_SIZE:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail="File size exceeds the allowed limit."
        )

    # 3. Content-Type validation (Magic Bytes) to prevent XSS/Spoofing
    # Read the first 2048 bytes to determine the MIME type
    content_header = await file.read(2048)
    await file.seek(0)
    mime_type = magic.from_buffer(content_header, mime=True)
    
    if mime_type not in ALLOWED_MIME_TYPES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid file content type detected."
        )
    
    return mime_type

@router.post("/", response_model=DocumentMetadataSchema, status_code=status.HTTP_201_CREATED)
async def upload_document(
    file: UploadFile = File(...),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """
    Securely upload a receipt document, validate content, and store metadata.
    """
    # Validate content and get actual MIME type
    detected_mime = await validate_file(file)

    # Sanitize the original filename for storage and response headers
    safe_original_name = secure_filename(file.filename)
    if not safe_original_name:
        safe_original_name = f"upload_{uuid.uuid4().hex}"

    # Generate a unique ID and safe storage path
    file_uuid = str(uuid.uuid4())
    extension = Path(safe_original_name).suffix.lower()
    safe_storage_name = f"{file_uuid}{extension}"
    
    # Secure path joining and validation using absolute paths
    base_dir = os.path.abspath(UPLOAD_DIR)
    file_path = os.path.abspath(os.path.join(base_dir, safe_storage_name))
    
    if not file_path.startswith(base_dir):
         raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid storage path")

    try:
        with open(file_path, "wb") as buffer:
            while content := await file.read(1024 * 1024):
                buffer.write(content)
    except Exception:
        if os.path.exists(file_path):
            os.remove(file_path)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Could not save file to disk."
        )

    # Save metadata to database for ownership tracking and IDOR prevention
    new_doc = Document(
        id=file_uuid,
        owner_id=current_user.id,
        original_name=safe_original_name,
        file_path=file_path,
        content_type=detected_mime,
        size=os.path.getsize(file_path)
    )
    db.add(new_doc)
    db.commit()
    db.refresh(new_doc)

    return {
        "id": new_doc.id,
        "filename": new_doc.original_name,
        "content_type": new_doc.content_type,
        "size": new_doc.size
    }

@router.get("/", response_model=List[DocumentMetadataSchema])
async def list_documents(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """
    List only the documents belonging to the authenticated user.
    """
    documents = db.query(Document).filter(Document.owner_id == current_user.id).all()
    return [
        {
            "id": doc.id,
            "filename": doc.original_name,
            "content_type": doc.content_type,
            "size": doc.size
        } for doc in documents
    ]

@router.get("/{document_id}")
async def get_document(
    document_id: UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """
    Retrieve a document by ID with strict ownership validation (IDOR protection).
    """
    doc = db.query(Document).filter(Document.id == str(document_id)).first()
    
    if not doc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Document not found")
    
    # IDOR check: Verify the current user owns this document
    if doc.owner_id != current_user.id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied")

    # Path traversal and existence check using absolute paths
    abs_path = os.path.abspath(doc.file_path)
    if not abs_path.startswith(os.path.abspath(UPLOAD_DIR)) or not os.path.exists(abs_path):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="File missing on disk")

    return FileResponse(
        path=abs_path,
        media_type=doc.content_type,
        filename=doc.original_name
    )

@router.delete("/{document_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_document(
    document_id: UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """
    Securely delete a document and its associated file after ownership verification.
    """
    doc = db.query(Document).filter(Document.id == str(document_id)).first()
    
    if not doc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Document not found")
    
    # IDOR check: Verify ownership before deletion
    if doc.owner_id != current_user.id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied")

    # Path validation for removal
    abs_path = os.path.abspath(doc.file_path)
    if abs_path.startswith(os.path.abspath(UPLOAD_DIR)) and os.path.exists(abs_path):
        os.remove(abs_path)
    
    # Remove metadata from database
    db.delete(doc)
    db.commit()
    
    return None