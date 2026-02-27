import os
from contextlib import asynccontextmanager
from fastapi import FastAPI, Depends, HTTPException, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse

from src.api.v1.api import api_router
from src.core.config import settings
from src.api.deps import get_current_active_user

@asynccontextmanager
async def lifespan(app: FastAPI):
    """
    Handle application startup and shutdown events.
    Ensures required directories exist. Schema migrations are handled via Alembic.
    """
    # Ensure the upload directory exists
    if not os.path.exists(settings.UPLOAD_DIR):
        os.makedirs(settings.UPLOAD_DIR, mode=0o755, exist_ok=True)
    
    yield

def get_application() -> FastAPI:
    """
    Initialize and configure the FastAPI application with security best practices.
    """
    application = FastAPI(
        title=settings.PROJECT_NAME,
        version=settings.VERSION,
        openapi_url=f"{settings.API_V1_STR}/openapi.json",
        debug=settings.DEBUG,
        lifespan=lifespan
    )

    # Configure CORS middleware
    if settings.BACKEND_CORS_ORIGINS:
        application.add_middleware(
            CORSMiddleware,
            allow_origins=[str(origin).rstrip("/") for origin in settings.BACKEND_CORS_ORIGINS],
            allow_credentials=True,
            allow_methods=["*"],
            allow_headers=["*"],
        )

    @application.get(f"{settings.API_V1_STR}/uploads/{{file_path:path}}", tags=["uploads"])
    async def serve_protected_upload(
        file_path: str,
        current_user: any = Depends(get_current_active_user)
    ):
        """
        Securely serves uploaded documents.
        - Requires authentication.
        - Prevents Path Traversal.
        - Prevents Stored XSS via forced download and CSP headers.
        """
        upload_dir = os.path.abspath(settings.UPLOAD_DIR)
        requested_path = os.path.abspath(os.path.join(upload_dir, file_path))

        # Path Traversal Protection
        if not requested_path.startswith(upload_dir):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Access denied"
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