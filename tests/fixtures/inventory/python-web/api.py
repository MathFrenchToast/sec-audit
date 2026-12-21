from fastapi import APIRouter, Depends

router = APIRouter()

@router.get("/items/{item_id}", dependencies=[Depends(require_auth)])
def get_item(item_id: int):
    return {"id": item_id}

@router.post("/public/webhook")
def webhook(url: str):
    return requests.get(url)
