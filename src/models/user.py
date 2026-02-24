import os
import re
from sqlalchemy import Column, Integer, String
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import validates
from werkzeug.security import generate_password_hash, check_password_hash

Base = declarative_base()

class User(Base):
    """
    User model representing a system user with secure password storage and validation.
    Provides compatibility with Werkzeug-based authentication systems.
    """
    __tablename__ = 'users'

    id = Column(Integer, primary_key=True, autoincrement=True)
    email = Column(String(255), unique=True, nullable=False, index=True)
    password_hash = Column(String(255), nullable=False)

    def __init__(self, email: str, password: str):
        """
        Initializes a User instance. Input validation is performed before assignment.
        Attribute assignment to self.email triggers the @validates decorator automatically.
        """
        if not email:
            raise ValueError("Email address is required")
        if not password:
            raise ValueError("Password is required")
        
        self.email = email
        self.set_password(password)

    @validates('email')
    def validate_email_format(self, key, email):
        """
        Validates the email format and ensures it is stored in lowercase.
        """
        if not email:
            raise ValueError("Email address is required")
        
        # RFC 5322 compliant regex for basic email validation
        email_regex = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
        if not re.match(email_regex, email):
            raise ValueError("Invalid email format")
        
        return email.lower().strip()

    def set_password(self, password: str) -> None:
        """
        Hashes the provided password using Werkzeug security helpers.
        Enforces minimum security standards for password length (synchronized with API layers).
        """
        if not password:
            raise ValueError("Password is required")
            
        # Minimum password length requirement
        if len(password) < 12:
            raise ValueError("Password must be at least 12 characters long")

        # Uses Werkzeug's default secure hashing (PBKDF2 with SHA256) for system compatibility
        self.password_hash = generate_password_hash(password)

    def check_password(self, password: str) -> bool:
        """
        Verifies a plaintext password against the stored hash.
        Uses constant-time comparison provided by Werkzeug to prevent timing attacks.
        """
        if not password or not self.password_hash:
            return False
            
        return check_password_hash(self.password_hash, password)

    def __repr__(self):
        return f"<User(id={self.id}, email='{self.email}')>"