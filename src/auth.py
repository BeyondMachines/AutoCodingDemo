import os
from datetime import datetime, timedelta, timezone
from typing import Optional, List, Any

from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from jose import JWTError, jwt
from werkzeug.security import generate_password_hash, check_password_hash
from pydantic import BaseModel, EmailStr, Field

# Configuration and Environment Variables
# Secret key is retrieved from environment variables and checked for presence
SECRET_KEY = os.environ.get("JWT_SECRET_KEY")
if not SECRET_KEY:
    raise RuntimeError("JWT_SECRET_KEY environment variable is not set")

ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = int(os.environ.get("ACCESS_TOKEN_EXPIRE_MINUTES", "30"))

# OAuth2 scheme
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="login")

# --- Pydantic Models ---

class Token(BaseModel):
    access_token: str
    token_type: str

class TokenData(BaseModel):
    username: Optional[str] = None
    roles: List[str] = []

class UserBase(BaseModel):
    username: str = Field(..., min_length=3, max_length=50)
    email: EmailStr

class UserCreate(UserBase):
    password: str = Field(..., min_length=8)

class UserOut(UserBase):
    id: int
    is_active: bool = True
    roles: List[str] = []

    class Config:
        from_attributes = True

# --- Utility Functions ---

def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verifies a password against its hash using Werkzeug's default mechanism."""
    return check_password_hash(hashed_password, plain_password)

def get_password_hash(password: str) -> str:
    """Hashes a password using Werkzeug's default method."""
    return generate_password_hash(password)

def create_access_token(data: dict, expires_delta: Optional[timedelta] = None) -> str:
    """Generates a signed JWT token with an expiration timestamp."""
    to_encode = data.copy()
    if expires_delta:
        expire = datetime.now(timezone.utc) + expires_delta
    else:
        expire = datetime.now(timezone.utc) + timedelta(minutes=15)
    
    to_encode.update({"exp": expire})
    encoded_jwt = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    return encoded_jwt

# --- Database Abstraction Logic ---

async def get_user_from_db(username: str) -> Optional[Any]:
    """
    Interface to fetch a user from the database by username.
    In production, this should be replaced with an actual DB query (e.g., SQLAlchemy/Tortoise).
    """
    # Placeholder for database lookup logic
    # Example: return await User.objects.get_or_none(username=username)
    return None

# --- Dependencies ---

async def get_current_user(token: str = Depends(oauth2_scheme)) -> UserOut:
    """
    Dependency to validate the JWT and fetch the current user from the database.
    Fixes the critical vulnerability where user identity was hardcoded.
    """
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username: str = payload.get("sub")
        if username is None:
            raise credentials_exception
        token_data = TokenData(username=username)
    except JWTError:
        raise credentials_exception

    # FIX: Fetch the actual user from the database instead of returning a mock identity
    user = await get_user_from_db(token_data.username)
    
    if user is None:
        raise credentials_exception
    
    # Validation via Pydantic handles ORM-to-model conversion
    return UserOut.model_validate(user)

async def require_admin(current_user: UserOut = Depends(get_current_user)) -> UserOut:
    """
    Dependency to enforce Role-Based Access Control (RBAC). 
    Requires the user to have the 'admin' role.
    """
    if "admin" not in current_user.roles:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Operation not permitted. Administrative access required."
        )
    return current_user

# --- Authentication Logic ---

async def authenticate_user(username: str, password: str) -> Optional[Any]:
    """
    Verifies user credentials against the database.
    Implements secure password verification to replace previous stubs.
    """
    user = await get_user_from_db(username)
    if not user:
        return None
    
    # Retrieve the hashed password from the user object and verify it
    # Assumes the database user object has a 'hashed_password' attribute
    hashed_password = getattr(user, "hashed_password", None)
    if not hashed_password or not verify_password(password, hashed_password):
        return None
        
    return user

def generate_auth_response(username: str, roles: List[str]):
    """
    Generates the final JWT authentication response for valid logins.
    """
    access_token_expires = timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    access_token = create_access_token(
        data={"sub": username, "roles": roles},
        expires_delta=access_token_expires
    )
    return {"access_token": access_token, "token_type": "bearer"}