import os
import shutil
import uuid
from datetime import datetime, timedelta
from pathlib import Path
from typing import List, Optional

from fastapi import FastAPI, APIRouter, Request, Depends, HTTPException, status, File, UploadFile, Query
from fastapi.responses import JSONResponse
from pydantic import BaseModel, EmailStr, Field
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded
from sqlalchemy.orm import Session
from sqlalchemy import select
from werkzeug.security import check_password_hash
from werkzeug.utils import secure_filename
from jose import jwt

# Corrected imports for reliability and runtime stability
from src.database import get_db
from src.auth import User

# Configuration from environment variables
UPLOAD_FOLDER = os.getenv('UPLOAD_FOLDER', '/var/lib/app/data/uploads')
ALLOWED_EXTENSIONS = {'png', 'jpg', 'jpeg', 'pdf', 'docx'}
JWT_SECRET_KEY = os.getenv('JWT_SECRET_KEY')
MAX_CONTENT_LENGTH = int(os.getenv('MAX_CONTENT_LENGTH', 16 * 1024 * 1024))
ACCESS_TOKEN_EXPIRE_MINUTES = int(os.getenv('ACCESS_TOKEN_EXPIRE_MINUTES', 30))
ALGORITHM = "HS256"

if not JWT_SECRET_KEY:
    raise RuntimeError("JWT_SECRET_KEY environment variable is not set. Application cannot start.")

# Ensure upload directory exists and is restricted
upload_path = Path(UPLOAD_FOLDER)
if not upload_path.exists():
    upload_path.mkdir(parents=True, mode=0o755)

# Initialize Rate Limiter
limiter = Limiter(key_func=get_remote_address, default_limits=[os.getenv("GLOBAL_RATE_LIMIT", "200/day")])
api_router = APIRouter()

# Input Models
class LoginRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=50)
    password: str = Field(..., min_length=1)

class PasswordResetRequest(BaseModel):
    email: EmailStr

# JWT Helper with expiration (Fixes CRITICAL: Infinite JWT Session Duration)
def create_access_token(data: dict):
    to_encode = data.copy()
    expire = datetime.utcnow() + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, JWT_SECRET_KEY, algorithm=ALGORITHM)

async def get_current_user(request: Request, db: Session = Depends(get_db)):
    auth_header = request.headers.get("Authorization")
    if not auth_header or not auth_header.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Unauthorized")
    
    token = auth_header.split(" ")[1]
    try:
        payload = jwt.decode(token, JWT_SECRET_KEY, algorithms=[ALGORITHM])
        user_id: str = payload.get("sub")
        if user_id is None:
            raise HTTPException(status_code=401, detail="Unauthorized")
        return user_id
    except jwt.JWTError:
        raise HTTPException(status_code=401, detail="Unauthorized")

def allowed_file(filename: str) -> bool:
    return '.' in filename and \
           filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

@api_router.post('/login')
@limiter.limit("5/minute")
async def login(request: Request, login_data: LoginRequest, db: Session = Depends(get_db)):
    """
    Secure login using database-backed authentication and JWT with expiration.
    """
    user = db.execute(select(User).filter_by(username=login_data.username)).scalar_one_or_none()

    if user and check_password_hash(user.hashed_password, login_data.password):
        access_token = create_access_token(data={"sub": str(user.id)})
        return {"status": "success", "access_token": access_token}

    raise HTTPException(status_code=401, detail="Unauthorized")

@api_router.post('/password-reset')
@limiter.limit("3/hour")
async def request_password_reset(request: Request, reset_data: PasswordResetRequest):
    """
    Sensitive endpoint: Rate limited and input validated.
    """
    # Business logic for password reset...
    return {"message": "If the account exists, a reset link has been sent."}

@api_router.get('/search')
@limiter.limit("10/minute")
async def high_resource_search(
    request: Request, 
    q: str = Query(..., min_length=3, max_length=100),
    user_id: str = Depends(get_current_user)
):
    """
    High-resource endpoint: Requires authentication and query validation.
    """
    query = q.strip()
    # Intensive database search logic...
    return {"results": [], "query": query}

@api_router.post('/upload', status_code=201)
@limiter.limit("2/minute")
async def upload_document(
    request: Request,
    file: UploadFile = File(...),
    user_id: str = Depends(get_current_user)
):
    """
    High-resource endpoint: Enforces unique filenames and strict size limits.
    Fixes CRITICAL: File Overwrite Vulnerability and Missing Runtime Dependencies (shutil).
    """
    # Check file size manually
    file.file.seek(0, 2)
    file_size = file.file.tell()
    file.file.seek(0)
    
    if file_size > MAX_CONTENT_LENGTH:
        raise HTTPException(status_code=413, detail="File too large")

    if not file.filename or not allowed_file(file.filename):
        raise HTTPException(status_code=400, detail="File type not allowed")

    # Prevent file overwriting by generating a unique filename (Fixes MEDIUM/CRITICAL)
    original_filename = secure_filename(file.filename)
    unique_filename = f"{uuid.uuid4().hex}_{original_filename}"
    save_path = upload_path / unique_filename

    # Safety check for path traversal
    if not os.path.abspath(save_path).startswith(os.path.abspath(UPLOAD_FOLDER)):
        raise HTTPException(status_code=400, detail="Invalid file path")

    try:
        with save_path.open("wb") as buffer:
            shutil.copyfileobj(file.file, buffer)
    except Exception:
        raise HTTPException(status_code=500, detail="Server configuration error")
    finally:
        file.file.close()

    return {"message": "File uploaded successfully", "file": unique_filename}

# Exception handlers for the main app
def register_error_handlers(app: FastAPI):
    app.state.limiter = limiter
    app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

    @app.exception_handler(413)
    async def request_entity_too_large_handler(request: Request, exc: Exception):
        return JSONResponse(
            status_code=413,
            content={"error": "File too large", "details": "The uploaded file exceeds the maximum allowed size."}
        )