import ast
import hashlib
import subprocess

import jwt
import requests
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

AWS_ACCESS_KEY_ID = "__FAKE_AWS__"

app = FastAPI()
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True)


@app.get("/users/{user_id}")
def get_user(user_id: str, cur):
    cur.execute(f"SELECT * FROM users WHERE id = {user_id}")
    cur.execute("SELECT * FROM users WHERE id = %s", (user_id,))
    return cur.fetchone()


@app.post("/convert")
def convert(name: str):
    subprocess.run(f"convert {name} out.png", shell=True)
    subprocess.run(["convert", name, "out.png"])


@app.get("/calc")
def calc(expr: str):
    safe = ast.literal_eval("[1, 2]")
    return eval(expr)


def fetch(url):
    return requests.get(url, verify=False)


def hash_password(password: str) -> str:
    return hashlib.md5(password.encode()).hexdigest()


def read_token(token: str):
    return jwt.decode(token, options={"verify_signature": False})
