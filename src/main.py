import os
from contextlib import asynccontextmanager
from sqlalchemy.orm import Session
from fastapi import FastAPI, Depends, HTTPException, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse

from src.api.v1.api import api_router
from src.core.config import settings
from src.api.deps import get_current_active_user, get_db
from src import models

@asynccontextmanager
async def lifespan(app: FastAPI):
    """
    Handle application startup and shutdown events.
    Ensures required directories exist with restricted permissions.
    """
    # Use realpath to resolve any potential symlinks in the base directory configuration
    upload_dir = os.path.realpath(settings.UPLOAD_DIR)
    # Ensure the upload directory exists with restrictive permissions (0o700)
    # This prevents other system users from accessing the directory.
    if not os.path.exists(upload_dir):
        os.makedirs(upload_dir, mode=0o700, exist_ok=True)
    
    yield

def get_application() -> FastAPI:
    """
    Initialize and configure the FastAPI application with security best practices.
    """
    # debug is set via settings, typically controlled by environment variables
    application = FastAPI(
        title=settings.PROJECT_NAME,
        version=settings.VERSION,
        openapi_url=f"{settings.API_V1_STR}/openapi.json",
        debug=settings.DEBUG,
        lifespan=lifespan
    )

    # Configure CORS middleware with explicit methods and headers
    if settings.BACKEND_CORS_ORIGINS:
        application.add_middleware(
            CORSMiddleware,
            allow_origins=[str(origin).rstrip("/") for origin in settings.BACKEND_CORS_ORIGINS],
            allow_credentials=True,
            allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS", "PATCH"],
            allow_headers=[
                "Content-Type", 
                "Authorization", 
                "Accept", 
                "X-Requested-With"
            ],
        )

    @application.get(f"{settings.API_V1_STR}/uploads/{{file_path:path}}", tags=["uploads"])
    async def serve_protected_upload(
        file_path: str,
        db: Session = Depends(get_db),
        current_user: models.User = Depends(get_current_active_user)
    ):
        """
        Securely serves uploaded documents.
        - Requires authentication.
        - Prevents Path Traversal via realpath and commonpath verification.
        - Prevents IDOR via database ownership check.
        - Prevents Stored XSS via forced download and CSP headers.
        """
        # Resolve symlinks and ensure absolute path for both base and requested file
        base_upload_dir = os.path.realpath(settings.UPLOAD_DIR)
        requested_path = os.path.realpath(os.path.join(base_upload_dir, file_path))

        # Path Traversal Protection: Verify that the resolved path is inside the base directory.
        # os.path.commonpath is the secure way to prevent access to sibling directories.
        try:
            if os.path.commonpath([base_upload_dir, requested_path]) != base_upload_dir:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Access denied"
                )
        except ValueError:
            # commonpath raises ValueError if paths are on different drives (Windows)
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Access denied"
            )

        # Database-backed authorization check to prevent IDOR
        # Verify that the file exists in the database and belongs to the current user
        db_file = db.query(models.Document).filter(
            models.Document.file_path == file_path,
            models.Document.owner_id == current_user.id
        ).first()

        if not db_file:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Access denied: You do not have permission to access this file."
            )

        if not os.path.exists(requested_path) or not os.path.isfile(requested_path):
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="File not found"
            )

        # Secure file delivery
        return FileResponse(
            requested_path,
            media_type="application/octet-stream",
            headers={
                # Force download to prevent browser from executing HTML/SVG scripts (XSS Protection)
                "Content-Disposition": f'attachment; filename="{os.path.basename(requested_path)}"',
                # Restrictive CSP to prevent any execution in the application context
                "Content-Security-Policy": "default-src 'none'; sandbox",
                "X-Content-Type-Options": "nosniff",
                "X-Frame-Options": "DENY"
            }
        )

    # Register the main API router
    application.include_router(api_router, prefix=settings.API_V1_STR)

    return application

app = get_application()