import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from app.database import get_db
from app.utils.security import decode_access_token

_bearer = HTTPBearer(auto_error=False)
_401 = HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Not authenticated",
                     headers={"WWW-Authenticate": "Bearer"})


def get_current_user(creds: HTTPAuthorizationCredentials | None = Depends(_bearer),
                     db=Depends(get_db)) -> dict:
    if creds is None:
        raise _401
    try:
        payload = decode_access_token(creds.credentials)
    except jwt.PyJWTError:
        raise _401
    user = db.users.find_one({"_id": payload.get("sub")})
    if not user or not user.get("is_active", True):
        raise _401
    return user  # role is read from the DB, not trusted from the token


def require_role(*roles: str):
    def checker(user: dict = Depends(get_current_user)) -> dict:
        if user["role"] not in roles:
            raise HTTPException(status_code=403, detail="Insufficient permissions")
        return user
    return checker
