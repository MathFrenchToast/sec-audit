import os
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
import jwt

DEBUG = False
SECRET_KEY = os.environ["SECRET_KEY"]
SESSION_COOKIE_SECURE = True
SESSION_COOKIE_HTTPONLY = True

app = FastAPI(debug=False)
app.add_middleware(CORSMiddleware, allow_origins=["https://app.example.com"], allow_credentials=True)

def parse_tok(tok):
    return jwt.decode(tok, os.environ["JWT_KEY"], algorithms=["HS256"])
