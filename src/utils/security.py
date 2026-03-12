import os
import logging
from typing import Optional, List, Dict, Any, Union
import bleach
from passlib.context import CryptContext

# Configuration and Environment Variables
DEBUG = os.getenv("APP_DEBUG", "False").lower() == "true"
MAX_CONTENT_LENGTH = int(os.getenv("MAX_SANITIZATION_LENGTH", "1048576"))  # Default 1MB
BCRYPT_ROUNDS = int(os.getenv("BCRYPT_ROUNDS", "12"))

# Password hashing setup
pwd_context = CryptContext(
    schemes=["bcrypt"],
    deprecated="auto",
    bcrypt__rounds=BCRYPT_ROUNDS
)

# Default Sanitization Whitelists
# Configurable via environment variables if needed (comma-separated strings)
DEFAULT_ALLOWED_TAGS = os.getenv(
    "ALLOWED_HTML_TAGS",
    "a,abbr,acronym,b,blockquote,code,em,i,li,ol,strong,ul,p,br,h1,h2,h3,h4,h5,h6,pre,img,hr"
).split(",")

DEFAULT_ALLOWED_ATTRIBUTES = {
    "a": ["href", "title", "rel"],
    "img": ["src", "alt", "title", "width", "height"],
    "*": ["class"]
}

DEFAULT_ALLOWED_PROTOCOLS = ["http", "https", "mailto", "data"]

# Initialize Logger
logging.basicConfig(level=logging.DEBUG if DEBUG else logging.INFO)
logger = logging.getLogger(__name__)

def sanitize_html(content: Union[str, Any], tags: Optional[List[str]] = None, attributes: Optional[Dict[str, List[str]]] = None) -> str:
    """
    Sanitizes HTML/Markdown content to prevent XSS attacks.
    Uses bleach to strip dangerous tags and attributes.
    """
    if content is None:
        return ""

    if not isinstance(content, str):
        logger.warning(f"Sanitization input received non-string type: {type(content)}")
        return ""

    # Input validation: Size limit to prevent DoS via extremely large strings
    if len(content) > MAX_CONTENT_LENGTH:
        logger.error(f"Input content length {len(content)} exceeds maximum limit.")
        raise ValueError("Content too large for sanitization.")

    try:
        allowed_tags = tags if tags is not None else DEFAULT_ALLOWED_TAGS
        allowed_attrs = attributes if attributes is not None else DEFAULT_ALLOWED_ATTRIBUTES

        # bleach.clean is the industry standard for server-side HTML sanitization in Python
        clean_content = bleach.clean(
            content,
            tags=allowed_tags,
            attributes=allowed_attrs,
            protocols=DEFAULT_ALLOWED_PROTOCOLS,
            strip=True,
            strip_comments=True
        )
        return clean_content
    except Exception as e:
        logger.error(f"Critical error during HTML sanitization: {str(e)}")
        # Return empty string rather than potentially dangerous raw content in case of failure
        return ""

def hash_password(password: str) -> str:
    """
    Hashes a password using the bcrypt algorithm via passlib.
    """
    if not password or not isinstance(password, str):
        raise ValueError("Password must be a non-empty string.")
    
    # Validation for minimum security standards
    if len(password) < 8:
        raise ValueError("Password does not meet minimum complexity requirements.")

    return pwd_context.hash(password)

def verify_password(plain_password: str, hashed_password: str) -> bool:
    """
    Verifies a plain text password against a stored hash.
    """
    if not plain_password or not hashed_password:
        return False
    
    try:
        return pwd_context.verify(plain_password, hashed_password)
    except Exception as e:
        logger.error(f"Password verification failure: {str(e)}")
        return False

def validate_text_input(text: Any, min_len: int = 1, max_len: int = 255) -> str:
    """
    General purpose input validation for strings.
    """
    if not isinstance(text, str):
        raise ValueError("Input must be a string.")
    
    cleaned_text = text.strip()
    if len(cleaned_text) < min_len or len(cleaned_text) > max_len:
        raise ValueError(f"Input length must be between {min_len} and {max_len} characters.")
    
    return cleaned_text

def is_debug_enabled() -> bool:
    """
    Returns the current debug state, defaulting to False for production safety.
    """
    return DEBUG

# Usage Example (Internal Logic Only)
if __name__ == "__main__":
    # This block is for testing purposes and ensures debug mode is handled correctly
    if is_debug_enabled():
        logger.debug("Security utility loaded in debug mode.")
    else:
        logger.info("Security utility loaded in production mode.")