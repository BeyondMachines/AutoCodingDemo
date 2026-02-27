import os
from datetime import datetime, timedelta, timezone
from typing import Optional, List

from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from jose import JWTError, jwt
from passlib.context import CryptContext
from pydantic import BaseModel, EmailStr, Field

# Configuration and Environment Variables
SECRET_KEY = os.getenv("JWT_SECRET_KEY")
if not SECRET_KEY:
    raise RuntimeError("JWT_SECRET_KEY environment variable is not set")

ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "30"))

# Password Hashing Context
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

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
    return pwd_context.verify(plain_password, hashed_password)

def get_password_hash(password: str) -> str:
    return pwd_context.hash(password)

def create_access_token(data: dict, expires_delta: Optional[timedelta] = None) -> str:
    to_encode = data.copy()
    if expires_delta:
        expire = datetime.now(timezone.utc) + expires_delta
    else:
        expire = datetime.now(timezone.utc) + timedelta(minutes=15)
    
    to_encode.update({"exp": expire})
    encoded_jwt = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    return encoded_jwt

# --- Dependencies ---

async def get_current_user(token: str = Depends(oauth2_scheme)) -> UserOut:
    """
    Dependency to validate JWT and return the current user.
    Note: In a real application, this would query a database.
    """
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username: str = payload.get("sub")
        roles: List[str] = payload.get("roles", [])
        if username is None:
            raise credentials_exception
        token_data = TokenData(username=username, roles=roles)
    except JWTError:
        raise credentials_exception

    # Placeholder: In production, fetch user from DB here
    # user = db.query(User).filter(User.username == token_data.username).first()
    # if user is None: raise credentials_exception
    
    # Mocking a user object for demonstration of logic
    user = UserOut(
        id=1, 
        username=token_data.username, 
        email=f"{token_data.username}@example.com",
        roles=token_data.roles
    )
    return user

async def require_admin(current_user: UserOut = Depends(get_current_user)) -> UserOut:
    """
    Dependency to ensure the current user has administrative privileges.
    """
    if "admin" not in current_user.roles:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Operation not permitted. Administrative access required."
        )
    return current_user

# --- Authentication Logic Stubs ---

async def authenticate_user(username: str, password: str):
    """
    Logic to verify user credentials against a database.
    Implemented as a reference for the login route.
    """
    # 1. Fetch user from DB: user = db.get_user(username)
    # 2. if not user: return False
    # 3. if not verify_password(password, user.hashed_password): return False
    # 4. return user
    pass

def generate_auth_response(username: str, roles: List[str]):
    """
    Generates a JWT access token for a valid user.
    """
    access_token_expires = timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    access_token = create_access_token(
        data={"sub": username, "roles": roles},
        expires_delta=access_token_expires
    )
    return {"access_token": access_token, "token_type": "bearer"}