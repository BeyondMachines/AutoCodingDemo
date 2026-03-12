import os
from fastapi import Request, HTTPException
from fastapi.responses import JSONResponse

async def rate_limit_handler(request: Request, exc: HTTPException):
    """
    Standardized FastAPI error handler for HTTP 429 (Too Many Requests).
    
    Constructs a secure JSON response and populates standard Rate-Limit headers.
    Ensures security by limiting info disclosure and preventing caching.
    """
    # Load configuration from environment variables
    env = os.environ.get('APP_ENV', 'production').lower()
    debug_mode = os.environ.get('APP_DEBUG', 'false').lower() == 'true'

    # Standardized response body
    response_payload = {
        "status": "error",
        "code": 429,
        "message": "Too many requests. Please try again later."
    }

    # Only expose specific error details in development or debug modes
    # Uses FastAPI's 'detail' attribute instead of Flask's 'description'
    if (debug_mode or env == 'development') and hasattr(exc, 'detail'):
        response_payload["details"] = str(exc.detail)

    # Security Headers: Hardening and Cache Control
    headers = {
        "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
        "Pragma": "no-cache",
        "X-Content-Type-Options": "nosniff",
        "Content-Type": "application/json"
    }

    # Standard Rate Limit Headers
    # Handles attributes typically set by rate-limiting middleware or manual exceptions
    limit = getattr(exc, 'limit', None)
    remaining = getattr(exc, 'remaining', None)
    retry_after = getattr(exc, 'retry_after', None)
    reset_time = getattr(exc, 'reset', None)

    if limit is not None:
        headers['X-RateLimit-Limit'] = str(limit)
    
    if remaining is not None:
        headers['X-RateLimit-Remaining'] = str(remaining)
    
    if retry_after is not None:
        # Retry-After can be an integer (seconds) or an HTTP-date string
        headers['Retry-After'] = str(retry_after)
    
    if reset_time is not None:
        headers['X-RateLimit-Reset'] = str(reset_time)

    # If the exception already has headers defined, merge them
    if getattr(exc, 'headers', None):
        headers.update(exc.headers)

    return JSONResponse(
        status_code=429,
        content=response_payload,
        headers=headers
    )

def register_error_handlers(app):
    """
    Registers the rate limit handler to the FastAPI application instance.
    """
    app.add_exception_handler(429, rate_limit_handler)