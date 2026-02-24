import os
from datetime import timedelta
from flask_jwt_extended import JWTManager

class Config:
    """
    Base configuration class. 
    Production-quality settings focusing on security and environment-based configuration.
    """
    # Security: Load secrets from environment variables
    # No hardcoded defaults for sensitive keys to prevent accidental insecure deployments
    SECRET_KEY = os.environ.get("SECRET_KEY")
    JWT_SECRET_KEY = os.environ.get("JWT_SECRET_KEY")

    # Security: Disable debug mode by default
    DEBUG = False
    TESTING = False

    # Security: Use strong password hashing complexity (used by extensions like Flask-Bcrypt)
    try:
        BCRYPT_LOG_ROUNDS = int(os.environ.get("BCRYPT_LOG_ROUNDS", 12))
    except (ValueError, TypeError):
        BCRYPT_LOG_ROUNDS = 12

    # JWT Configuration
    # Default to 1 hour (3600 seconds) if not specified or if input is invalid
    try:
        _jwt_expiry = int(os.environ.get("JWT_ACCESS_TOKEN_EXPIRES_SECONDS", 3600))
    except (ValueError, TypeError):
        _jwt_expiry = 3600
    
    JWT_ACCESS_TOKEN_EXPIRES = timedelta(seconds=_jwt_expiry)
    
    # Security: Prevent CSRF and ensure cookie safety if using cookies for JWT
    JWT_COOKIE_SECURE = True
    JWT_COOKIE_CSRF_PROTECT = True
    JWT_ERROR_MESSAGE_KEY = "error"

    @classmethod
    def validate_config(cls):
        """
        Validates that critical security environment variables are set.
        Should be called during application startup.
        """
        required_vars = ["SECRET_KEY", "JWT_SECRET_KEY"]
        missing = [var for var in required_vars if not getattr(cls, var)]
        
        if missing and not os.environ.get("FLASK_DEBUG", "false").lower() == "true":
            raise RuntimeError(f"Missing required security configuration: {', '.join(missing)}")

def init_jwt(app):
    """
    Links the JWTManager to the Flask application instance.
    Validates configuration before initialization.
    """
    # Ensure configuration is valid for production
    if not app.testing:
        Config.validate_config()
        
    jwt_manager = JWTManager(app)
    
    # Example of a standard identity loader or callback could go here
    # to further secure the JWT implementation.
    
    return jwt_manager

# Configuration mapping for different environments
class ProductionConfig(Config):
    pass

class DevelopmentConfig(Config):
    DEBUG = True
    # Lower rounds for speed in development, but never in production
    BCRYPT_LOG_ROUNDS = 4

class TestingConfig(Config):
    TESTING = True
    JWT_ACCESS_TOKEN_EXPIRES = timedelta(seconds=5)
    BCRYPT_LOG_ROUNDS = 4
    SECRET_KEY = "testing-only-secret"
    JWT_SECRET_KEY = "testing-only-jwt-secret"

config_map = {
    "production": ProductionConfig,
    "development": DevelopmentConfig,
    "testing": TestingConfig,
    "default": ProductionConfig
}