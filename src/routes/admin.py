import os
from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session
from src.database import get_db
from src.models.document import Document
from src.models.user import User
from src.auth import get_current_admin_user

# Configuration loaded from environment variables
API_VERSION = os.getenv("API_VERSION", "v1")
DEBUG_MODE = os.getenv("DEBUG", "False").lower() == "true"

# Use FastAPI APIRouter for architectural consistency and security context integration
admin_router = APIRouter(prefix="/admin", tags=["admin"])

@admin_router.get("/documents")
async def get_all_documents(
    db: Session = Depends(get_db),
    current_admin: User = Depends(get_current_admin_user),
    limit: int = Query(default=50, ge=1, le=100, description="Number of documents to return"),
    offset: int = Query(default=0, ge=0, description="Number of documents to skip")
):
    """
    Admin-only endpoint to retrieve a comprehensive list of all documents 
    uploaded by every user in the system. Pagination is implemented to ensure 
    performance and prevent Denial of Service.
    """
    try:
        # Optimized query using a join to retrieve Document and User metadata in one trip
        # This resolves potential N+1 query performance issues
        base_query = (
            db.query(Document, User)
            .join(User, Document.user_id == User.id)
            .order_by(Document.created_at.desc())
        )

        total_count = base_query.count()
        query_results = base_query.offset(offset).limit(limit).all()

        documents_data = []
        for document, owner in query_results:
            # Internal server state validation
            if not document.id or not owner.id:
                continue

            documents_data.append({
                "document_metadata": {
                    "id": str(document.id),
                    "filename": document.filename,
                    "extension": document.extension,
                    "size_bytes": document.size_bytes,
                    "mime_type": document.mime_type,
                    "created_at": document.created_at.isoformat() if document.created_at else None,
                    "checksum": document.sha256_hash
                    # CRITICAL FIX: storage_path removed to prevent internal path disclosure
                },
                "owner": {
                    "user_id": str(owner.id),
                    "username": owner.username,
                    "email": owner.email,
                    "roles": owner.roles, # CRITICAL FIX: User model uses 'roles' (JSON list)
                    "is_active": owner.is_active
                }
            })

        return {
            "status": "success",
            "metadata": {
                "total_records": total_count,
                "limit": limit,
                "offset": offset,
                "api_version": API_VERSION
            },
            "documents": documents_data
        }

    except Exception:
        # Secure error handling: Avoid leaking traceback or internal logic
        raise HTTPException(
            status_code=500,
            detail="Internal server error occurred during document retrieval."
        )

# Ensure debug mode is handled via environment or application entry point, not here.
if __name__ == "__main__":
    if DEBUG_MODE:
        print("Warning: Running in a development context.")