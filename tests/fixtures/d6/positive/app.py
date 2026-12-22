from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
import jwt

DEBUG = True
SECRET_KEY = "super-hardcoded-django-secret"
SESSION_COOKIE_SECURE = False

app = FastAPI(debug=True)
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True)

@csrf_exempt
def webhook(request):
    return None

def parse_tok(tok):
    jwt.decode(tok, options={"verify_signature": False})
    return jwt.decode(tok, key="", algorithms=["none"])
