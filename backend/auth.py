# backend/auth.py

from datetime import datetime, timedelta, timezone

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jose import JWTError, jwt


# ============================================================
# JWT CONFIGURATION
# ============================================================

SECRET_KEY = "SOC_ANALYZER_CHANGE_THIS_SECRET_KEY_2026"

ALGORITHM = "HS256"

ACCESS_TOKEN_EXPIRE_MINUTES = 60


# ============================================================
# DEMO USERS
# ============================================================

USERS = {
    "admin": {
        "username": "admin",
        "full_name": "SOC Administrator",
        "role": "SOC_ADMIN",
        "password": "Admin@123",
    },
    "analyst": {
        "username": "analyst",
        "full_name": "SOC Analyst",
        "role": "SOC_ANALYST",
        "password": "Analyst@123",
    },
}


# ============================================================
# HTTP BEARER
# ============================================================

security = HTTPBearer(
    auto_error=False
)


# ============================================================
# PASSWORD VERIFICATION
# ============================================================

def verify_password(
    plain_password: str,
    stored_password: str,
) -> bool:

    if not plain_password:
        return False

    if not stored_password:
        return False

    return plain_password == stored_password


# ============================================================
# PASSWORD HASH
# ============================================================

def hash_password(password: str) -> str:
    """
    Temporary demo implementation.

    Production version should use Argon2 or bcrypt
    with environment-managed credentials.
    """

    return password


# ============================================================
# AUTHENTICATE USER
# ============================================================

def authenticate_user(
    username: str,
    password: str,
):
    user = USERS.get(username)

    if not user:
        return None

    if not verify_password(
        password,
        user["password"],
    ):
        return None

    return {
        "username": user["username"],
        "full_name": user["full_name"],
        "role": user["role"],
    }


# ============================================================
# GET USER
# ============================================================

def get_user(username: str):

    user = USERS.get(username)

    if not user:
        return None

    return {
        "username": user["username"],
        "full_name": user["full_name"],
        "role": user["role"],
    }


# ============================================================
# CREATE JWT
# ============================================================

def create_access_token(
    username: str,
    role: str,
):

    expire = (
        datetime.now(timezone.utc)
        + timedelta(
            minutes=ACCESS_TOKEN_EXPIRE_MINUTES
        )
    )

    payload = {
        "sub": username,
        "role": role,
        "exp": expire,
    }

    return jwt.encode(
        payload,
        SECRET_KEY,
        algorithm=ALGORITHM,
    )


# ============================================================
# DECODE JWT
# ============================================================

def decode_access_token(token: str):

    try:

        payload = jwt.decode(
            token,
            SECRET_KEY,
            algorithms=[ALGORITHM],
        )

        username = payload.get("sub")
        role = payload.get("role")

        if not username:
            return None

        return {
            "username": username,
            "role": role,
        }

    except JWTError:
        return None


# ============================================================
# CURRENT USER
# ============================================================

def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(
        security
    ),
):

    if credentials is None:

        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required",
            headers={
                "WWW-Authenticate": "Bearer"
            },
        )

    token = credentials.credentials

    payload = decode_access_token(token)

    if payload is None:

        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token",
            headers={
                "WWW-Authenticate": "Bearer"
            },
        )

    username = payload.get(
        "username"
    )

    user = get_user(username)

    if user is None:

        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found",
            headers={
                "WWW-Authenticate": "Bearer"
            },
        )

    return user


# ============================================================
# ROLE CHECKING
# ============================================================

def require_roles(
    *allowed_roles,
):

    def role_checker(
        current_user=Depends(
            get_current_user
        ),
    ):

        if current_user["role"] not in allowed_roles:

            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient permissions",
            )

        return current_user

    return role_checker