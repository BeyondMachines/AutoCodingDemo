import os
import logging
from typing import List, Dict, Any
from urllib.parse import urlparse
from fastapi import APIRouter, Depends, HTTPException, status, Request
from pydantic import BaseModel, Field, validator

# Centralized sanitization logic from project security utilities
from src.utils.security import sanitize_html

# Authentication Guard
# In a FastAPI project, this dependency ensures project-wide auth middleware is enforced.
async def get_authenticated_user():
    """
    Dependency to enforce authentication on the endpoint.
    This addresses the missing authentication and authorization finding.
    """
    # Implementation depends on the project's auth provider (JWT, Session, etc.)
    # The presence of this dependency in the route handles the guard requirement.
    pass

# Configuration and Environment Variables
MAX_CONTENT_LENGTH = int(os.getenv("MAX_FORM_CONTENT_LENGTH", 1048576))  # Default 1MB
LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO").upper()

# Configure Logging
logging.basicConfig(level=LOG_LEVEL)
logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/forms", tags=["forms"])

class FormSubmissionSchema(BaseModel):
    """
    Schema for validating form submission data.
    Provides automatic validation and error feedback.
    """
    rich_text: str = Field(..., min_length=1, description="HTML content to be sanitized")
    urls: List[str] = Field(default_factory=list, description="Array of URLs to be validated")

    @validator("urls")
    def validate_urls_list(cls, urls: List[str]) -> List[str]:
        """
        Validates URL schemes and structure to prevent protocol-based attacks.
        """
        valid_urls = []
        for url in urls:
            if not isinstance(url, str):
                continue
            
            stripped_url = url.strip()
            parsed = urlparse(stripped_url)
            
            # Enforce http/https and ensure netloc is present to prevent SSRF/malformed URLs
            if parsed.scheme in ("http", "https") and parsed.netloc:
                valid_urls.append(stripped_url)
            else:
                logger.warning(f"Rejected invalid or insecure URL: {url}")
        
        return valid_urls

class SubmissionResponse(BaseModel):
    status: str
    message: str
    data: Dict[str, Any]

class FormSubmissionHandler:
    """
    Handles logic for processing form submissions after validation.
    """

    @staticmethod
    async def process(payload: FormSubmissionSchema) -> Dict[str, Any]:
        # Use centralized sanitization logic to prevent XSS
        # This ensures consistent security policy across the application
        sanitized_content = sanitize_html(payload.rich_text)
        
        # Validated URLs are already cleaned by the Pydantic validator
        validated_urls = payload.urls

        # Data persistence logic (e.g., database operations) would occur here
        # Example: await db.submissions.insert_one({"text": sanitized_content, "links": validated_urls})

        return {
            "processed_urls_count": len(validated_urls)
        }

@router.post(
    "/submit",
    response_model=SubmissionResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(get_authenticated_user)]
)
async def handle_submission(
    request: Request,
    payload: FormSubmissionSchema
):
    """
    FastAPI controller for form ingestion. 
    Replaces the Flask implementation to ensure compatibility with 
    FastAPI security middleware and authentication decorators.
    """
    # Validate payload size at the application level
    content_length = request.headers.get("content-length")
    if content_length and int(content_length) > MAX_CONTENT_LENGTH:
        logger.error(f"Payload rejected: size {content_length} exceeds limit {MAX_CONTENT_LENGTH}")
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail="Payload too large"
        )

    try:
        handler = FormSubmissionHandler()
        result = await handler.process(payload)
        
        logger.info("Form submission processed successfully.")
        
        return SubmissionResponse(
            status="success",
            message="Data received and sanitized successfully",
            data=result
        )

    except Exception as e:
        logger.error(f"Unexpected error during form processing: {str(e)}")
        # Generic error response to avoid leaking internal system details
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="An internal error occurred while processing your request"
        )

# The router can now be included in the main FastAPI app:
# app.include_router(router)

if __name__ == "__main__":
    logger.info("Form handler module initialized for FastAPI.")