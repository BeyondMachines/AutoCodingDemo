import enum
from datetime import datetime, timezone
from typing import Optional
from sqlalchemy import Column, Integer, String, Text, ForeignKey, DateTime, Enum
from sqlalchemy.orm import relationship, declarative_base, validates
from werkzeug.security import generate_password_hash, check_password_hash
import re

Base = declarative_base()

class UserRole(enum.Enum):
    ADMIN = "admin"
    EMPLOYEE = "employee"

class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, autoincrement=True)
    email = Column(String(255), unique=True, nullable=False, index=True)
    password_hash = Column(String(255), nullable=False)
    role = Column(Enum(UserRole), default=UserRole.EMPLOYEE, nullable=False)
    bio = Column(Text, nullable=True)

    # Relationships
    documents = relationship("Document", back_populates="owner", cascade="all, delete-orphan")

    def __init__(self, email: str, role: UserRole = UserRole.EMPLOYEE, bio: Optional[str] = None):
        self.email = email
        self.role = role
        self.bio = bio

    def set_password(self, password: str) -> None:
        """
        Hashes the password using Werkzeug's default (scrypt as of recent versions).
        """
        if not password or len(password) < 12:
            raise ValueError("Password must be at least 12 characters long.")
        self.password_hash = generate_password_hash(password)

    def check_password(self, password: str) -> bool:
        """
        Verifies the password against the stored hash.
        """
        return check_password_hash(self.password_hash, password)

    @validates("email")
    def validate_email(self, key, address):
        """
        Basic regex validation for email format.
        """
        if not address:
            raise ValueError("Email address is required.")
        if not re.match(r"[^@]+@[^@]+\.[^@]+", address):
            raise ValueError("Invalid email format.")
        return address.lower()

    def __repr__(self):
        return f"<User(id={self.id}, email='{self.email}', role='{self.role.value}')>"

class Document(Base):
    __tablename__ = "documents"

    id = Column(Integer, primary_key=True, autoincrement=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    filename = Column(String(255), nullable=False)
    file_path = Column(String(1024), nullable=False)
    file_type = Column(String(100), nullable=False)
    upload_date = Column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False)

    # Relationships
    owner = relationship("User", back_populates="documents")

    def __init__(self, user_id: int, filename: str, file_path: str, file_type: str):
        self.user_id = user_id
        self.filename = filename
        self.file_path = file_path
        self.file_type = file_type

    @validates("filename")
    def validate_filename(self, key, name):
        """
        Ensure filename does not contain path traversal characters.
        """
        if not name:
            raise ValueError("Filename is required.")
        if "/" in name or "\\" in name:
            raise ValueError("Filename contains invalid characters.")
        return name

    def __repr__(self):
        return f"<Document(id={self.id}, filename='{self.filename}', user_id={self.user_id})>"

# Configuration helpers for production initialization
def get_engine_settings():
    """
    Returns database configuration parameters, ensuring sensitive data 
    is managed via environment variables.
    """
    import os
    db_uri = os.getenv("DATABASE_URL")
    if not db_uri:
        # Defaulting to a safe local sqlite for dev, but requiring URL in prod
        db_uri = "sqlite:///./app_default.db"
    
    # Disable echo/debug unless explicitly enabled in environment
    debug_mode = os.getenv("DB_DEBUG", "False").lower() == "true"
    
    return db_uri, debug_mode