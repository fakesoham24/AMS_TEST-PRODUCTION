from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, field_validator
from backend.auth import hash_password, verify_password, create_access_token, get_current_user
from backend.database import get_db
import re

router = APIRouter(prefix="/api/auth", tags=["Authentication"])

# Allowed email domain — only emails from this domain can log in
ALLOWED_EMAIL_DOMAIN = "@dvconsulting.co.in"


class LoginRequest(BaseModel):
    email: str
    password: str

    @field_validator("email")
    @classmethod
    def validate_email(cls, v):
        v = v.strip().lower()
        if not re.match(r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$', v):
            raise ValueError("Invalid email format")
        return v


@router.post("/login")
def login(data: LoginRequest, db=Depends(get_db)):
    email = data.email.lower().strip()

    # Enforce domain restriction for all users (users + consultants)
    if not email.endswith(ALLOWED_EMAIL_DOMAIN):
        raise HTTPException(
            status_code=403,
            detail=f"Access restricted to {ALLOWED_EMAIL_DOMAIN} email addresses only"
        )

    cursor = db.cursor()

    # 1. Try users table first
    user = cursor.execute(
        "SELECT * FROM users WHERE email = ?", (email,)
    ).fetchone()

    if user:
        if not verify_password(data.password, user["password_hash"]):
            raise HTTPException(status_code=401, detail="Invalid credentials")
        if not user["is_active"]:
            raise HTTPException(status_code=403, detail="Account is disabled. Contact administrator.")

        token = create_access_token(data={
            "sub": str(user["id"]),
            "role": user["role"],
            "user_type": "user"
        })

        return {
            "access_token": token,
            "token_type": "bearer",
            "user": {
                "id": user["id"],
                "username": user["username"],
                "email": user["email"],
                "full_name": user["full_name"],
                "role": user["role"],
                "global_payment_access": bool(user["global_payment_access"])
            }
        }

    # 2. Try consultants table
    consultant = cursor.execute(
        "SELECT * FROM consultants WHERE email = ?", (email,)
    ).fetchone()

    if consultant:
        consultant = dict(consultant)
        # Check if consultant has a password set
        if not consultant.get("password_hash"):
            raise HTTPException(
                status_code=401,
                detail="Consultant account not activated. Contact administrator to set your password."
            )
        if not verify_password(data.password, consultant["password_hash"]):
            raise HTTPException(status_code=401, detail="Invalid credentials")
        if not consultant.get("is_active", 1):
            raise HTTPException(status_code=403, detail="Account is disabled. Contact administrator.")

        token = create_access_token(data={
            "sub": str(consultant["id"]),
            "role": "consultant",
            "user_type": "consultant"
        })

        return {
            "access_token": token,
            "token_type": "bearer",
            "user": {
                "id": consultant["id"],
                "username": f"consultant_{consultant['id']}",
                "email": consultant["email"],
                "full_name": consultant["name"],
                "role": "consultant",
                "consultant_id": consultant["id"],
                "designation": consultant.get("designation", ""),
                "global_payment_access": False
            }
        }

    # 3. No match found
    raise HTTPException(status_code=401, detail="Invalid credentials")


@router.get("/me")
def get_me(current_user: dict = Depends(get_current_user)):
    response = {
        "id": current_user["id"],
        "username": current_user.get("username", ""),
        "email": current_user["email"],
        "full_name": current_user["full_name"],
        "role": current_user["role"],
        "global_payment_access": bool(current_user.get("global_payment_access", False)),
        "created_at": current_user.get("created_at")
    }

    # Add consultant-specific fields
    if current_user["role"] == "consultant":
        response["consultant_id"] = current_user.get("consultant_id")
        response["designation"] = current_user.get("designation", "")

    return response
