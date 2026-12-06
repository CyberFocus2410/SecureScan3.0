"""Orders route calling external Stripe API without auth (contradicts OpenAPI)."""
import requests
import stripe
from fastapi import APIRouter

router = APIRouter(prefix="/api")


@router.post("/orders")
def create_order(amount: int):
    requests.post("https://api.stripe.com/v1/charges", timeout=5)
    return {"status": "ok", "sdk": stripe.__name__, "amount": amount}
