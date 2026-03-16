import os
from urllib.parse import urlparse
from dotenv import load_dotenv

# Load environment variables from .env file
load_dotenv()

class ConfigError(Exception):
    """Raised when application configuration is missing or invalid."""
    pass

class Config:
    """
    Application configuration loader.
    Strictly validates environment variables to ensure production security.
    """

    def __init__(self):
        # Default to production if not specified
        self.ENV = os.getenv("APP_ENV", "production")
        
        # Disable debug mode by default for security
        self.DEBUG = os.getenv("DEBUG", "False").lower() in ("true", "1", "yes")
        
        # Security: SECRET_KEY is required for cryptographic operations (hashing, signing)
        self.SECRET_KEY = os.getenv("SECRET_KEY")
        
        # Integration: Webhook URL for notifications
        self.WEBHOOK_URL = os.getenv("WEBHOOK_URL")

        self._validate()

    def _validate(self):
        """Validates that critical settings are present and secure."""
        
        # Enforce SECRET_KEY in production environments
        if self.ENV == "production" and not self.SECRET_KEY:
            raise ConfigError("SECRET_KEY environment variable is mandatory in production")

        # Validate Webhook URL
        if not self.WEBHOOK_URL:
            raise ConfigError("WEBHOOK_URL environment variable is required")

        parsed_url = urlparse(self.WEBHOOK_URL)
        if not all([parsed_url.scheme, parsed_url.netloc]):
            raise ConfigError(f"WEBHOOK_URL is not a valid URL: {self.WEBHOOK_URL}")

        # Enforce TLS for external webhooks in production
        if self.ENV == "production" and parsed_url.scheme != "https":
            raise ConfigError("WEBHOOK_URL must use HTTPS in production for secure transmission")

# Export a single instance of the configuration
settings = Config()