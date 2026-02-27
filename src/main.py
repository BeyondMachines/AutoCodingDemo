import os
from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

from src.api.v1.api import api_router
from src.core.config import settings
from src.db.session import engine
from src.db.base import Base

@asynccontextmanager
async def lifespan(app: FastAPI):
    """
    Handle application startup and shutdown events.
    Initializes database tables and ensures required directories exist.
    """
    # Initialize database tables
    # Note: In production environments, database migrations (e.g., Alembic) are preferred
    Base.metadata.create_all(bind=engine)
    
    # Ensure the upload directory exists for static file serving
    if not os.path.exists(settings.UPLOAD_DIR):
        os.makedirs(settings.UPLOAD_DIR, mode=0o755, exist_ok=True)
    
    yield

def get_application() -> FastAPI:
    """
    Initialize and configure the FastAPI application.
    """
    application = FastAPI(
        title=settings.PROJECT_NAME,
        version=settings.VERSION,
        openapi_url=f"{settings.API_V1_STR}/openapi.json",
        debug=settings.DEBUG,  # Defaults to False in production config
        lifespan=lifespan
    )

    # Configure CORS middleware
    # BACKEND_CORS_ORIGINS should be a list of allowed origins from environment variables
    if settings.BACKEND_CORS_ORIGINS:
        application.add_middleware(
            CORSMiddleware,
            allow_origins=[str(origin).rstrip("/") for origin in settings.BACKEND_CORS_ORIGINS],
            allow_credentials=True,
            allow_methods=["*"],
            allow_headers=["*"],
        )

    # Static file serving for uploaded documents
    # Used for local development and small-scale deployments
    application.mount(
        "/static/uploads",
        StaticFiles(directory=settings.UPLOAD_DIR),
        name="uploads"
    )

    # Register the main API router containing all sub-routes
    application.include_router(api_router, prefix=settings.API_V1_STR)

    return application

app = get_application()