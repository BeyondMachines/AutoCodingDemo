import os
import re
import secrets
import logging
from datetime import datetime, timedelta
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, status, Request
from pydantic import BaseModel, EmailStr, Field, validator
from sqlalchemy.orm import Session
from sqlalchemy import text
from werkzeug.security import generate_password_hash

from src.database import get_db
from src.models import User

# Configuration and Environment Setup
TOKEN_EXPIRY_HOURS = int(os.environ.get("TOKEN_EXPIRY_HOURS", "1"))
MIN_PASSWORD_LENGTH = 12

# Initialize Router
router = APIRouter(prefix="/password-reset", tags=["password-reset"])

# Configure Logging
logger = logging.getLogger(__name__)

# --- Centralized Validation Utilities ---

def validate_password_complexity(password: str) -> bool:
    """
    Enforces password complexity requirements.
    """
    if len(password) < MIN_PASSWORD_LENGTH:
        return False
    if not any(c.isupper() for c in password):
        return False
    if not any(c.islower() for c in password):
        return False
    if not any(c.isdigit() for c in password):
        return False
    if not any(c in "!@#$%^&*()-_=+[]{}|;:,.<>?/" for c in password):
        return False
    return True

# --- Request Models ---

class ResetRequest(BaseModel):
    email: EmailStr

class ResetConfirm(BaseModel):
    token: str
    password: str

    @validator('password')
    def password_complexity(cls, v):
        if not validate_password_complexity(v):
            raise ValueError(
                f"Password must be at least {MIN_PASSWORD_LENGTH} characters and include "
                "uppercase, lowercase, digits, and special characters."
            )
        return v

# --- Endpoints ---

@router.post("/request", status_code=status.HTTP_200_OK)
async def request_reset(payload: ResetRequest, db: Session = Depends(get_db)):
    """
    Generates a unique token for password reset and saves it via raw SQL UPDATE.
    Prevents account enumeration by returning a generic message regardless of email existence.
    """
    email = payload.email.lower().strip()
    success_msg = {"message": "If an account matches that email, a reset link has been sent."}

    try:
        # Check if user exists using ORM
        user = db.query(User).filter(User.email == email).first()
        
        if user:
            token = secrets.token_urlsafe(64)
            expiry = datetime.utcnow() + timedelta(hours=TOKEN_EXPIRY_HOURS)
            
            # Save token and expiry via raw SQL UPDATE as requested
            query = text("""
                UPDATE users 
                SET reset_token = :token, reset_expiry = :expiry 
                WHERE email = :email
            """)
            db.execute(query, {"token": token, "expiry": expiry, "email": email})
            db.commit()
            
            # Logic to send an email with the token would go here in production
            logger.info(f"Password reset initiated for user ID: {user.id}")
        else:
            # Log attempt for non-existent email without exposing to user
            logger.info(f"Password reset attempted for non-existent email: {email}")

        return success_msg

    except Exception as e:
        db.rollback()
        logger.error(f"Error during reset request: {str(e)}")
        # We still return 200 to genericize the response, but internal logging captures the error
        return success_msg

@router.post("/confirm", status_code=status.HTTP_200_OK)
async def confirm_reset(payload: ResetConfirm, db: Session = Depends(get_db)):
    """
    Verifies the token and updates the password using complexity validation and strong hashing.
    """
    try:
        now = datetime.utcnow()
        
        # Verify token existence and expiry using the User model
        # Using correct attribute names: hashed_password, reset_token, reset_expiry
        user = db.query(User).filter(
            User.reset_token == payload.token,
            User.reset_expiry > now
        ).first()

        if not user:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid or expired reset token"
            )

        # Secure password hashing (Werkzeug default)
        # Note: Project uses 'hashed_password' column
        user.hashed_password = generate_password_hash(payload.password)
        
        # Invalidate the used token
        user.reset_token = None
        user.reset_expiry = None
        
        db.commit()
        logger.info(f"Password successfully reset for user ID: {user.id}")

        return {"message": "Password has been successfully updated"}

    except HTTPException:
        raise
    except Exception as e:
        db.rollback()
        logger.error(f"Error during reset confirmation: {str(e)}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="An internal error occurred"
        )

# --- Database Migration Reference ---
# To support the above logic, the following SQL must be executed in the database migration:
# ALTER TABLE users ADD COLUMN reset_token VARCHAR(255) DEFAULT NULL;
# ALTER TABLE users ADD COLUMN reset_expiry DATETIME DEFAULT NULL;
# CREATE INDEX idx_reset_token ON users(reset_token);