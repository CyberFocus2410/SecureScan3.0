"""User API routes with explicit auth boundary and PII."""
from fastapi import APIRouter, Depends

from app.models import UserModel

router = APIRouter(prefix="/api")


def get_current_user():
    return {"id": "u-1"}


@router.get("/users/{user_id}")
def get_user(user_id: str, email: str = "", current_user=Depends(get_current_user)):
    return {"user_id": user_id, "email": email, "model": UserModel.__tablename__}
