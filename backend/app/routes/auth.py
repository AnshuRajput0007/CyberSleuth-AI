from uuid import uuid4
from fastapi import APIRouter, Depends, HTTPException
from pymongo.errors import DuplicateKeyError
from app.database import get_db
from app.dependencies.auth import get_current_user
from app.schemas.auth import LoginIn, RegisterIn, TokenOut, UserOut, user_out
from app.utils.security import (DUMMY_HASH, create_access_token, hash_password,
                                verify_password)
from app.utils.ratelimit import limit
from app.utils.time import utcnow_iso

router = APIRouter(prefix="/auth", tags=["auth"])


@router.post("/register", response_model=UserOut, status_code=201, dependencies=[Depends(limit("register", 10, 3600))])
def register(body: RegisterIn, db=Depends(get_db)):
    user = {"_id": uuid4().hex, "email": body.email, "full_name": body.full_name,
            "password_hash": hash_password(body.password),
            "role": "investigator",  # never client-controlled
            "is_active": True, "created_at": utcnow_iso()}
    try:
        db.users.insert_one(user)
    except DuplicateKeyError:
        raise HTTPException(status_code=409, detail="Email already registered")
    return user_out(user)


@router.post("/login", response_model=TokenOut, dependencies=[Depends(limit("login", 10, 60))])
def login(body: LoginIn, db=Depends(get_db)):
    user = db.users.find_one({"email": body.email})
    # Verify against a dummy hash for unknown users to reduce timing differences.
    ok = verify_password(body.password, user["password_hash"] if user else DUMMY_HASH)
    if not user or not ok or not user.get("is_active", True):
        raise HTTPException(status_code=401, detail="Invalid email or password")
    return TokenOut(access_token=create_access_token(user["_id"], user["role"]),
                    user=user_out(user))


@router.get("/me", response_model=UserOut)
def me(user: dict = Depends(get_current_user)):
    return user_out(user)
