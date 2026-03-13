import os
from pathlib import Path
from dotenv import load_dotenv

# Load environment variables from .env file
env_path = Path('.') / '.env'
load_dotenv(dotenv_path=env_path)

class Config:
    """Base configuration for the application."""

    # General Configuration
    DEBUG = os.environ.get("DEBUG", "False").lower() in ("true", "1", "t")
    TESTING = False
    
    # Security Configuration
    # Fallback to None ensures the application fails loudly if not provided in production
    SECRET_KEY = os.environ.get("SECRET_KEY")
    JWT_SECRET_KEY = os.environ.get("JWT_SECRET_KEY")
    
    # Password Hashing Configuration
    # Default to high complexity for scrypt/bcrypt
    BCRYPT_LOG_ROUNDS = int(os.environ.get("BCRYPT_LOG_ROUNDS", 12))
    
    # Database Configuration
    DB_USER = os.environ.get("DB_USER")
    DB_PASS = os.environ.get("DB_PASS")
    DB_HOST = os.environ.get("DB_HOST", "127.0.0.1")
    DB_NAME = os.environ.get("DB_NAME")
    DB_PORT = os.environ.get("DB_PORT", "5432")
    
    # Constructed Database URI (example for PostgreSQL)
    SQLALCHEMY_DATABASE_URI = os.environ.get(
        "DATABASE_URL",
        f"postgresql://{DB_USER}:{DB_PASS}@{DB_HOST}:{DB_PORT}/{DB_NAME}"
    )

    # API Configuration
    API_KEY = os.environ.get("API_KEY")

    @classmethod
    def validate(cls):
        """
        Validates that critical configuration variables are set.
        Raises ValueError if mandatory environment variables are missing.
        """
        required_vars = {
            "SECRET_KEY": cls.SECRET_KEY,
            "JWT_SECRET_KEY": cls.JWT_SECRET_KEY,
            "DB_USER": cls.DB_USER,
            "DB_PASS": cls.DB_PASS,
            "DB_NAME": cls.DB_NAME,
            "API_KEY": cls.API_KEY
        }
        
        missing = [var for var, value in required_vars.items() if not value]
        
        if missing:
            raise EnvironmentError(
                f"Missing required environment variables: {', '.join(missing)}. "
                "Ensure they are set in the .env file or system environment."
            )

class ProductionConfig(Config):
    """Production specific configuration."""
    DEBUG = False
    TESTING = False
    # Enforce secure cookie settings in production
    SESSION_COOKIE_SECURE = True
    REMEMBER_COOKIE_SECURE = True

class DevelopmentConfig(Config):
    """Development specific configuration."""
    DEBUG = True

class TestingConfig(Config):
    """Testing specific configuration."""
    TESTING = True
    DEBUG = True
    # Use an in-memory database or dedicated test DB
    SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"

# Run validation on import to catch configuration errors early
Config.validate()