import os
import re
from fastapi import FastAPI, HTTPException, Depends, status
from pydantic import BaseModel, EmailStr, field_validator
from sqlalchemy import create_engine, Column, Integer, String
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker, Session
from sqlalchemy.exc import IntegrityError
from werkzeug.security import generate_password_hash

# Configuration from environment variables
DATABASE_URL = os.environ.get("DATABASE_URL")

# Database Setup
engine = create_engine(DATABASE_URL)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

# User Model matching the schema requirements
class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True, index=True)
    email = Column(String, unique=True, index=True, nullable=False)
    username = Column(String, unique=True, index=True, nullable=False)
    password_hash = Column(String, nullable=False)

# Dependency to get the database session
def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

# FastAPI application initialization
app = FastAPI(debug=False)

class UserCreate(BaseModel):
    """
    Data Transfer Object for User Registration.
    Ensures security policy synchronization for password complexity.
    """
    email: EmailStr
    username: str
    password: str

    @field_validator("password")
    @classmethod
    def validate_password_complexity(cls, v: str) -> str:
        if len(v) < 12:
            raise ValueError("Password must be at least 12 characters long")
        if len(v) > 128:
            raise ValueError("Password must not exceed 128 characters")
        if not any(c.isupper() for c in v):
            raise ValueError("Password must contain at least one uppercase letter")
        if not any(c.isdigit() for c in v):
            raise ValueError("Password must contain at least one digit")
        if not re.search(r"[!@#$%^&*(),.?\":{}|<>]", v):
            raise ValueError("Password must contain at least one special character")
        return v

@app.post("/register", status_code=status.HTTP_201_CREATED)
def register(user_in: UserCreate, db: Session = Depends(get_db)):
    """
    Handles user registration using FastAPI and SQLAlchemy.
    Synchronized with the existing database schema and security policies.
    """
    try:
        # Secure password hashing using Werkzeug's default algorithm
        hashed_password = generate_password_hash(user_in.password)
        
        # Create and persist user while addressing the 'username' column requirement
        new_user = User(
            email=user_in.email,
            username=user_in.username,
            password_hash=hashed_password
        )
        
        db.add(new_user)
        db.commit()
        return {"message": "User registered successfully"}

    except IntegrityError:
        db.rollback()
        # Handle unique constraint violations for email or username to prevent duplicates
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email or username already exists"
        )
    except Exception:
        db.rollback()
        # Generic internal error to prevent leaking sensitive system information
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="An internal error occurred"
        )

if __name__ == "__main__":
    import uvicorn
    # Production configuration: Debug mode is disabled
    uvicorn.run(app, host="0.0.0.0", port=int(os.environ.get("PORT", 8000)))