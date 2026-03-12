import os
import logging
from typing import List, Dict, Any, Tuple
from urllib.parse import urlparse
import bleach
from flask import Request, jsonify

# Configuration and Environment Variables
ALLOWED_TAGS = os.getenv("ALLOWED_HTML_TAGS", "p,b,i,u,em,strong,a,ul,ol,li,br").split(",")
ALLOWED_ATTRS = {
    "a": ["href", "title", "rel"],
}
MAX_CONTENT_LENGTH = int(os.getenv("MAX_FORM_CONTENT_LENGTH", 1048576))  # Default 1MB
LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO").upper()

# Configure Logging
logging.basicConfig(level=LOG_LEVEL)
logger = logging.getLogger(__name__)

class FormSubmissionHandler:
    """
    Handles secure ingestion, sanitization, and validation of rich text 
    and URL arrays from form submissions.
    """

    @staticmethod
    def sanitize_rich_text(content: str) -> str:
        """
        Cleans HTML content to prevent XSS attacks.
        """
        if not content:
            return ""
        
        return bleach.clean(
            content,
            tags=ALLOWED_TAGS,
            attributes=ALLOWED_ATTRS,
            strip=True
        )

    @staticmethod
    def validate_urls(urls: List[str]) -> List[str]:
        """
        Validates a list of URLs and returns only the valid ones.
        Ensures proper schemes are used to prevent protocol-based attacks.
        """
        if not isinstance(urls, list):
            raise ValueError("URLs must be provided as an array/list.")

        valid_urls = []
        for url in urls:
            if not isinstance(url, str):
                continue
            
            parsed = urlparse(url.strip())
            # Enforce http/https and check for netloc presence
            if parsed.scheme in ("http", "https") and parsed.netloc:
                valid_urls.append(url.strip())
            else:
                logger.warning(f"Rejected invalid or insecure URL: {url}")
        
        return valid_urls

    def process_submission(self, request: Request) -> Tuple[Dict[str, Any], int]:
        """
        Main entry point for processing the form request.
        Expects JSON payload with 'rich_text' and 'urls' fields.
        """
        try:
            # Check content length
            if request.content_length and request.content_length > MAX_CONTENT_LENGTH:
                return {"error": "Payload too large"}, 413

            data = request.get_json(silent=True)
            if not data:
                return {"error": "Invalid JSON payload"}, 400

            rich_text_raw = data.get("rich_text", "")
            urls_raw = data.get("urls", [])

            # Validation and Sanitization
            sanitized_content = self.sanitize_rich_text(rich_text_raw)
            
            try:
                validated_urls = self.validate_urls(urls_raw)
            except ValueError as e:
                return {"error": str(e)}, 400

            # Logic for data persistence would go here
            # Example: db.save_submission(sanitized_content, validated_urls)

            logger.info("Form submission processed successfully.")
            
            return {
                "status": "success",
                "message": "Data received and sanitized successfully",
                "data": {
                    "processed_urls_count": len(validated_urls)
                }
            }, 201

        except Exception as e:
            logger.error(f"Unexpected error during form processing: {str(e)}")
            # Return a generic error to the client to avoid information leakage
            return {"error": "An internal error occurred while processing your request"}, 500

def handle_form_submission(request: Request):
    """
    Controller function to be wired to the API route.
    """
    handler = FormSubmissionHandler()
    response_data, status_code = handler.process_submission(request)
    return jsonify(response_data), status_code

# Example Flask/API Route setup (commented):
# @app.route('/api/v1/submit-form', methods=['POST'])
# def submit_form():
#     return handle_form_submission(request)

if __name__ == "__main__":
    # Ensure debug is false if run directly for any reason
    print("Form handler module loaded. Debug mode: OFF")
    pass