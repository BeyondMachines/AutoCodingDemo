import os
import logging
import socket
import ipaddress
import anyio
from typing import List, Dict, Any
from urllib.parse import urlparse
from fastapi import APIRouter, Depends, HTTPException, status, Request
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel, Field, field_validator
from jose import jwt, JWTError

# Centralized sanitization logic from project security utilities
from src.utils.security import sanitize_html

# Configuration and Environment Variables
# CRITICAL FIX: Align with project standard JWT_SECRET_KEY and remove insecure hardcoded fallback.
SECRET_KEY = os.environ.get("JWT_SECRET_KEY")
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
    Verifies JWT tokens using the project-standard secret key.
    """
    if not SECRET_KEY:
        logger.critical("JWT_SECRET_KEY environment variable is not set. Authentication will fail.")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Server configuration error",
        )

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
    Structural validation is handled by Pydantic; DNS/SSRF checks are deferred to the handler.
    """
    rich_text: str = Field(..., min_length=1, description="HTML content to be sanitized")
    urls: List[str] = Field(default_factory=list, description="Array of URLs to be validated")

    @field_validator("urls")
    @classmethod
    def validate_url_syntax(cls, urls: List[str]) -> List[str]:
        """
        Performs structural URL validation.
        Blocking DNS resolution is moved to the async processing layer.
        """
        valid_urls = []
        for url in urls:
            if not isinstance(url, str):
                continue
            
            stripped_url = url.strip()
            parsed = urlparse(stripped_url)
            
            # Enforce http/https and ensure netloc is present
            if parsed.scheme in ("http", "https") and parsed.netloc:
                valid_urls.append(stripped_url)
            else:
                logger.warning(f"Rejected malformed or insecure URL syntax: {url}")
        
        return valid_urls

class SubmissionResponse(BaseModel):
    status: str
    message: str
    data: Dict[str, Any]

class FormSubmissionHandler:
    """
    Handles logic for processing form submissions, including async SSRF mitigation.
    """

    @staticmethod
    async def is_url_ssrf_safe(url: str) -> bool:
        """
        Performs asynchronous DNS resolution to prevent blocking the event loop.
        Validates the resolved IP against private and restricted network ranges.
        """
        try:
            parsed = urlparse(url)
            hostname = parsed.hostname
            if not hostname:
                return False

            # CRITICAL FIX: Use anyio to run blocking DNS resolution in a worker thread,
            # preventing DoS via event loop exhaustion.
            addr_info = await anyio.to_thread.run_sync(
                socket.getaddrinfo, hostname, None, socket.AF_UNSPEC, socket.SOCK_STREAM
            )
            
            for info in addr_info:
                # info[4][0] is the resolved IP address string
                ip_str = info[4][0]
                ip_obj = ipaddress.ip_address(ip_str)
                
                # Check against private and reserved IP ranges to mitigate SSRF
                if any([
                    ip_obj.is_private,
                    ip_obj.is_loopback,
                    ip_obj.is_link_local,
                    ip_obj.is_multicast,
                    ip_obj.is_unspecified
                ]):
                    logger.warning(f"Rejected SSRF-prone URL: {url} resolved to internal IP {ip_str}")
                    return False
            
            return True
        except (socket.gaierror, ValueError, Exception) as e:
            logger.warning(f"URL validation or DNS resolution failed for {url}: {str(e)}")
            return False

    @staticmethod
    async def process(payload: FormSubmissionSchema) -> Dict[str, Any]:
        """
        Sanitizes input and performs final SSRF security checks on URLs.
        """
        # Use centralized sanitization logic to prevent XSS
        sanitized_content = sanitize_html(payload.rich_text)
        
        # CRITICAL FIX: Perform async SSRF checks here instead of inside the Pydantic validator
        validated_urls = []
        for url in payload.urls:
            if await FormSubmissionHandler.is_url_ssrf_safe(url):
                validated_urls.append(url)

        # NOTE: To fully mitigate DNS rebinding, any subsequent network request using 
        # these URLs should use the IP address resolved during the safety check above.
        
        # Example persistence logic: 
        # await db.submissions.insert_one({"text": sanitized_content, "links": validated_urls})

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
    Enforces authentication, payload size limits, and sanitization.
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
    logger.info("Form handler module initialized. Use an ASGI server like uvicorn to run.")