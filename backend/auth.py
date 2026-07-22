from datetime import datetime, timedelta, timezone
from typing import Optional
from jose import JWTError, jwt
from passlib.hash import bcrypt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from backend.config import SECRET_KEY, ALGORITHM, ACCESS_TOKEN_EXPIRE_MINUTES
from backend.database import get_db

security = HTTPBearer()


def hash_password(password: str) -> str:
    """Hash a password using bcrypt."""
    return bcrypt.hash(password)


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify a password against its hash."""
    return bcrypt.verify(plain_password, hashed_password)


def create_access_token(data: dict, expires_delta: Optional[timedelta] = None) -> str:
    """Create a JWT access token."""
    to_encode = data.copy()
    expire = datetime.now(timezone.utc) + (expires_delta or timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES))
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)


def decode_token(token: str) -> dict:
    """Decode and validate a JWT token."""
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        return payload
    except JWTError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token"
        )


def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(security), db=Depends(get_db)):
    """Get the current authenticated user from JWT token.
    Supports both users table and consultants table via user_type field in JWT."""
    payload = decode_token(credentials.credentials)
    user_id = payload.get("sub")
    user_type = payload.get("user_type", "user")  # default to "user" for backward compat

    if user_id is None:
        raise HTTPException(status_code=401, detail="Invalid token payload")

    cursor = db.cursor()

    if user_type == "consultant":
        # Look up from consultants table
        consultant = cursor.execute("SELECT * FROM consultants WHERE id = ?", (int(user_id),)).fetchone()
        if consultant is None:
            raise HTTPException(status_code=401, detail="Consultant not found")
        consultant = dict(consultant)
        if not consultant.get("is_active", 1):
            raise HTTPException(status_code=403, detail="Account is disabled")
        # Return a user-like dict with consultant-specific fields
        return {
            "id": consultant["id"],
            "username": f"consultant_{consultant['id']}",
            "email": consultant["email"],
            "full_name": consultant["name"],
            "role": "consultant",
            "is_active": consultant.get("is_active", 1),
            "consultant_id": consultant["id"],
            "designation": consultant.get("designation", ""),
            "global_payment_access": False,
            "created_at": consultant.get("created_at"),
            "updated_at": consultant.get("updated_at"),
        }
    else:
        # Standard user lookup
        user = cursor.execute("SELECT * FROM users WHERE id = ?", (int(user_id),)).fetchone()
        if user is None:
            raise HTTPException(status_code=401, detail="User not found")
        if not user["is_active"]:
            raise HTTPException(status_code=403, detail="Account is disabled")
        return dict(user)


def require_admin(current_user: dict = Depends(get_current_user)):
    """Require admin or manager role for access."""
    if current_user["role"] not in ("admin", "manager"):
        raise HTTPException(status_code=403, detail="Admin access required")
    return current_user


def require_admin_only(current_user: dict = Depends(get_current_user)):
    """Strictly admin-only (not manager). Used for user creation & credentials."""
    if current_user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Admin-only access required")
    return current_user
