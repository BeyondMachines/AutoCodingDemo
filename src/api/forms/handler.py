import os
import logging
import socket
import ipaddress
from typing import List, Dict, Any
from urllib.parse import urlparse
from fastapi import APIRouter, Depends, HTTPException, status, Request
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel, Field, field_validator
from jose import jwt, JWTError

# Centralized sanitization logic from project security utilities
from src.utils.security import sanitize_html

# Configuration and Environment Variables
SECRET_KEY = os.environ.get("AUTH_SECRET_KEY", "placeholder-secret-for-dev-only")
ALGORITHM = os.environ.get("AUTH_ALGORITHM", "HS256")
MAX_CONTENT_LENGTH = int(os.environ.get("MAX_FORM_CONTENT_LENGTH", 1048576))  # Default 1MB
LOG_LEVEL = os.environ.get("LOG_LEVEL", "INFO").upper()

# Configure Logging
logging.basicConfig(level=LOG_LEVEL)
logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/forms", tags=["forms"])
security = HTTPBearer()

async def get_authenticated_user(credentials: HTTPAuthorizationCredentials = Depends(security)) -> Dict[str, Any]:
    """
    Dependency to enforce authentication on the endpoint.
    Verifies JWT tokens to ensure only authorized users can submit data.
    """
    token = credentials.credentials
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        user_id: str = payload.get("sub")
        if user_id is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid token: missing identifier",
                headers={"WWW-Authenticate": "Bearer"},
            )
        return payload
    except JWTError as e:
        logger.error(f"JWT verification failed: {str(e)}")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Could not validate credentials",
            headers={"WWW-Authenticate": "Bearer"},
        )

class FormSubmissionSchema(BaseModel):
    """
    Schema for validating form submission data.
    Provides automatic validation and error feedback using Pydantic v2 syntax.
    """
    rich_text: str = Field(..., min_length=1, description="HTML content to be sanitized")
    urls: List[str] = Field(default_factory=list, description="Array of URLs to be validated")

    @field_validator("urls")
    @classmethod
    def validate_urls_list(cls, urls: List[str]) -> List[str]:
        """
        Validates URL schemes and structure while preventing SSRF attacks
        by blocking internal network ranges.
        """
        valid_urls = []
        for url in urls:
            if not isinstance(url, str):
                continue
            
            stripped_url = url.strip()
            parsed = urlparse(stripped_url)
            
            # Enforce http/https and ensure netloc is present
            if parsed.scheme not in ("http", "https") or not parsed.netloc:
                logger.warning(f"Rejected invalid or insecure URL scheme/structure: {url}")
                continue

            # SSRF Protection: Check if hostname resolves to internal/private IP
            try:
                hostname = parsed.hostname
                if not hostname:
                    continue
                
                # Resolve hostname to IP
                ip_address = socket.gethostbyname(hostname)
                ip_obj = ipaddress.ip_address(ip_address)
                
                # Check against private and reserved IP ranges
                if any([
                    ip_obj.is_private,
                    ip_obj.is_loopback,
                    ip_obj.is_link_local,
                    ip_obj.is_multicast,
                    ip_obj.is_unspecified
                ]):
                    logger.warning(f"Rejected SSRF-prone URL (Internal/Private IP): {url} -> {ip_address}")
                    continue
                        
            except (socket.gaierror, ValueError) as e:
                logger.warning(f"URL host resolution failed or invalid IP for {url}: {str(e)}")
                continue

            valid_urls.append(stripped_url)
        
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
        sanitized_content = sanitize_html(payload.rich_text)
        
        # Validated URLs are already cleaned and checked for SSRF by the Pydantic validator
        validated_urls = payload.urls

        # Data persistence logic would occur here
        # Example: await db.submissions.insert_one({"text": sanitized_content, "links": validated_urls})

        return {
            "processed_urls_count": len(validated_urls)
        }

@router.post(
    "/submit",
    response_model=SubmissionResponse,
    status_code=status.HTTP_201_CREATED
)
async def handle_submission(
    request: Request,
    payload: FormSubmissionSchema,
    user: Dict[str, Any] = Depends(get_authenticated_user)
):
    """
    FastAPI controller for form ingestion. 
    Enforces authentication, size limits, and sanitization.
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
        
        logger.info(f"Form submission processed successfully for user: {user.get('sub')}")
        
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

if __name__ == "__main__":
    logger.info("Form handler module initialized. Use an ASGI server to run the application.")

# Integration Note:
# In the main application entry point (e.g., main.py), include the router:
# from src.api.forms.handler import router as forms_router
# app.include_router(forms_router)
# Ensure any deployment (uvicorn/gunicorn) has debug=False in production.