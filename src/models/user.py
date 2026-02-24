import os
import bcrypt
import re
from sqlalchemy import Column, Integer, String
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import validates

Base = declarative_base()

class User(Base):
    """
    User model representing a system user with secure password storage and validation.
    """
    __tablename__ = 'users'

    id = Column(Integer, primary_key=True, autoincrement=True)
    email = Column(String(255), unique=True, nullable=False, index=True)
    password_hash = Column(String(128), nullable=False)

    def __init__(self, email: str, password: str):
        self.email = self.validate_email_format(email)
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
        Hashes the provided password using Bcrypt with a configurable work factor.
        """
        if not password:
            raise ValueError("Password is required")
            
        # Enforce minimum security standards for password length
        if len(password) < 12:
            raise ValueError("Password must be at least 12 characters long")

        # Load salt rounds from environment variable (defaulting to 12 for production safety)
        try:
            work_factor = int(os.getenv('BCRYPT_LOG_ROUNDS', 12))
        except ValueError:
            work_factor = 12
            
        # Ensure work factor is within safe bounds for Bcrypt
        work_factor = max(4, min(work_factor, 31))
        
        salt = bcrypt.gensalt(rounds=work_factor)
        hashed = bcrypt.hashpw(password.encode('utf-8'), salt)
        self.password_hash = hashed.decode('utf-8')

    def check_password(self, password: str) -> bool:
        """
        Verifies a plaintext password against the stored Bcrypt hash.
        Uses constant-time comparison provided by the bcrypt library.
        """
        if not password or not self.password_hash:
            return False
            
        return bcrypt.checkpw(
            password.encode('utf-8'), 
            self.password_hash.encode('utf-8')
        )

    def __repr__(self):
        return f"<User(id={self.id}, email='{self.email}')>"