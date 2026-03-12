import os
from flask import jsonify

def handle_rate_limit_error(e):
    """
    Standardized error handler for HTTP 429 (Too Many Requests).
    
    This handler constructs a secure JSON response and populates standard
    Rate-Limit headers. It adheres to production security standards by
    limiting information disclosure based on the environment configuration.
    """
    # Load configuration from environment variables
    env = os.getenv('APP_ENV', 'production').lower()
    debug_mode = os.getenv('APP_DEBUG', 'false').lower() == 'true'

    # Standardized response body
    # Only expose specific error details in development/debug modes
    response_payload = {
        "status": "error",
        "code": 429,
        "message": "Too many requests. Please try again later."
    }

    if debug_mode or env == 'development':
        if hasattr(e, 'description') and e.description:
            response_payload["details"] = str(e.description)

    response = jsonify(response_payload)
    response.status_code = 429

    # Standard Rate Limit Headers
    # These attributes are typically injected by rate-limiting middleware (e.g., Flask-Limiter)
    # or manually set when raising the exception.
    limit = getattr(e, 'limit', None)
    remaining = getattr(e, 'remaining', None)
    retry_after = getattr(e, 'retry_after', None)
    reset_time = getattr(e, 'reset', None)

    if limit is not None:
        response.headers['X-RateLimit-Limit'] = str(limit)
    
    if remaining is not None:
        response.headers['X-RateLimit-Remaining'] = str(remaining)
    
    if retry_after is not None:
        # Retry-After can be an integer (seconds) or an HTTP-date string
        response.headers['Retry-After'] = str(retry_after)
    
    if reset_time is not None:
        response.headers['X-RateLimit-Reset'] = str(reset_time)

    # Security: Ensure error responses are not cached
    response.headers['Cache-Control'] = 'no-store, no-cache, must-revalidate, max-age=0'
    response.headers['Pragma'] = 'no-cache'
    
    # Security: Add basic hardening headers if not handled by middleware
    response.headers['Content-Type'] = 'application/json'
    response.headers['X-Content-Type-Options'] = 'nosniff'

    return response

def register_error_handlers(app):
    """
    Registers the rate limit handler to the Flask application instance.
    """
    app.register_error_handler(429, handle_rate_limit_error)