import os, sqlite3, hashlib, secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, HTTPException, Depends, UploadFile, File, Form, Request
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from jose import jwt, JWTError
from pydantic import BaseModel, Field

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "socialconnect.db"
UPLOAD_DIR = BASE_DIR / "uploads"
UPLOAD_DIR.mkdir(exist_ok=True)
SECRET_KEY = os.getenv("SECRET_KEY", "CHANGE-THIS-SECRET-KEY-before-production-2026")
ALGORITHM = "HS256"
TOKEN_HOURS = 72

app = FastAPI(title="SocialConnect API", version="1.0.0")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=False, allow_methods=["*"], allow_headers=["*"])
app.mount("/uploads", StaticFiles(directory=str(UPLOAD_DIR)), name="uploads")
security = HTTPBearer(auto_error=False)


def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db():
    with db() as c:
        c.executescript('''
        CREATE TABLE IF NOT EXISTS users (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          username TEXT UNIQUE NOT NULL,
          password_hash TEXT NOT NULL,
          created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS posts (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
          content TEXT DEFAULT '', media_url TEXT DEFAULT '',
          created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS likes (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
          post_id INTEGER NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
          UNIQUE(user_id, post_id)
        );
        CREATE TABLE IF NOT EXISTS comments (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
          post_id INTEGER NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
          content TEXT NOT NULL, created_at TEXT NOT NULL
        );
        ''')

init_db()


def now():
    return datetime.now(timezone.utc).isoformat()


def hash_password(password: str, salt: Optional[str] = None):
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 180000).hex()
    return f"{salt}${digest}"


def verify_password(password: str, stored: str):
    try:
        salt, digest = stored.split("$", 1)
        return secrets.compare_digest(hash_password(password, salt).split("$", 1)[1], digest)
    except Exception:
        return False


def make_token(user_id: int, username: str):
    exp = datetime.now(timezone.utc) + timedelta(hours=TOKEN_HOURS)
    return jwt.encode({"sub": str(user_id), "username": username, "exp": exp}, SECRET_KEY, algorithm=ALGORITHM)


def current_user(creds: HTTPAuthorizationCredentials = Depends(security)):
    if not creds:
        raise HTTPException(status_code=401, detail="لومړی خپل حساب ته ننوځئ.")
    try:
        payload = jwt.decode(creds.credentials, SECRET_KEY, algorithms=[ALGORITHM])
        uid = int(payload.get("sub", "0"))
    except (JWTError, ValueError):
        raise HTTPException(status_code=401, detail="د ننوتلو ټوکن ناسم یا ختم شوی دی.")
    with db() as c:
        user = c.execute("SELECT id, username FROM users WHERE id=?", (uid,)).fetchone()
    if not user:
        raise HTTPException(status_code=401, detail="کارن ونه موندل شو.")
    return dict(user)


class AuthIn(BaseModel):
    username: str = Field(min_length=3, max_length=30)
    password: str = Field(min_length=8, max_length=128)

class PostIn(BaseModel):
    content: str = Field(default="", max_length=5000)

class CommentIn(BaseModel):
    content: str = Field(min_length=1, max_length=2000)

@app.get("/")
def root():
    return {"message": "SocialConnect API is running", "docs": "/docs"}

@app.get("/health")
def health():
    return {"status": "ok"}

@app.post("/register")
def register(data: AuthIn):
    username = data.username.strip()
    if not username:
        raise HTTPException(400, "Username تش نه شي پاتې کېدای.")
    try:
        with db() as c:
            cur = c.execute("INSERT INTO users(username,password_hash,created_at) VALUES(?,?,?)", (username, hash_password(data.password), now()))
            uid = cur.lastrowid
    except sqlite3.IntegrityError:
        raise HTTPException(409, "دا Username مخکې ثبت شوی دی. بل Username وټاکئ.")
    return {"message": "حساب جوړ شو", "access_token": make_token(uid, username), "token_type": "bearer", "username": username}

@app.post("/login")
def login(data: AuthIn):
    with db() as c:
        user = c.execute("SELECT * FROM users WHERE username=?", (data.username.strip(),)).fetchone()
    if not user or not verify_password(data.password, user["password_hash"]):
        raise HTTPException(401, "Username یا Password ناسم دی.")
    return {"access_token": make_token(user["id"], user["username"]), "token_type": "bearer", "username": user["username"]}

@app.get("/me")
def me(user=Depends(current_user)):
    return user


def post_dict(c, row):
    likes = c.execute("SELECT COUNT(*) FROM likes WHERE post_id=?", (row["id"],)).fetchone()[0]
    comments = c.execute('''SELECT comments.id, comments.content, comments.created_at, users.username
        FROM comments JOIN users ON users.id=comments.user_id WHERE comments.post_id=? ORDER BY comments.id''', (row["id"],)).fetchall()
    return {"id": row["id"], "username": row["username"], "content": row["content"], "media_url": row["media_url"], "created_at": row["created_at"], "likes_count": likes, "comments": [dict(x) for x in comments]}

@app.get("/posts")
def list_posts(user=Depends(current_user)):
    with db() as c:
        rows = c.execute('''SELECT posts.*, users.username FROM posts JOIN users ON users.id=posts.user_id ORDER BY posts.id DESC''').fetchall()
        return [post_dict(c, row) for row in rows]

@app.post("/posts")
async def create_post(request: Request, user=Depends(current_user)):
    content = ""
    media_url = ""
    ctype = request.headers.get("content-type", "")
    if "multipart/form-data" in ctype:
        form = await request.form()
        content = str(form.get("content", "")).strip()
        upload = form.get("file")
        if isinstance(upload, UploadFile) or (upload is not None and hasattr(upload, "read")):
            ext = Path(getattr(upload, "filename", "") or "").suffix.lower()
            allowed = {".jpg", ".jpeg", ".png", ".gif", ".webp", ".mp4", ".webm", ".mov"}
            if ext not in allowed:
                raise HTTPException(400, "یوازې انځور یا ویډیو پورته کولای شئ.")
            name = f"{secrets.token_hex(16)}{ext}"
            target = UPLOAD_DIR / name
            with target.open("wb") as out:
                while chunk := await upload.read(1024 * 1024):
                    out.write(chunk)
            media_url = f"/uploads/{name}"
    else:
        try:
            payload = await request.json()
            content = str(payload.get("content", "")).strip()
        except Exception:
            raise HTTPException(400, "د پوسټ معلومات سم نه دي.")
    if not content and not media_url:
        raise HTTPException(400, "مهرباني وکړئ متن یا انځور/ویډیو اضافه کړئ.")
    with db() as c:
        cur = c.execute("INSERT INTO posts(user_id,content,media_url,created_at) VALUES(?,?,?,?)", (user["id"], content, media_url, now()))
        pid = cur.lastrowid
        row = c.execute("SELECT posts.*, users.username FROM posts JOIN users ON users.id=posts.user_id WHERE posts.id=?", (pid,)).fetchone()
        return post_dict(c, row)

@app.post("/posts/upload")
def create_post_upload(content: str = Form(""), file: UploadFile = File(...), user=Depends(current_user)):
    ext = Path(file.filename or "").suffix.lower()
    allowed = {".jpg", ".jpeg", ".png", ".gif", ".webp", ".mp4", ".webm", ".mov"}
    if ext not in allowed:
        raise HTTPException(400, "یوازې انځور یا ویډیو پورته کولای شئ.")
    name = f"{secrets.token_hex(16)}{ext}"
    target = UPLOAD_DIR / name
    with target.open("wb") as out:
        while chunk := file.file.read(1024 * 1024):
            out.write(chunk)
    media_url = f"/uploads/{name}"
    with db() as c:
        cur = c.execute("INSERT INTO posts(user_id,content,media_url,created_at) VALUES(?,?,?,?)", (user["id"], content.strip(), media_url, now()))
        pid = cur.lastrowid
        row = c.execute("SELECT posts.*, users.username FROM posts JOIN users ON users.id=posts.user_id WHERE posts.id=?", (pid,)).fetchone()
        return post_dict(c, row)

@app.post("/posts/{post_id}/like")
def like_post(post_id: int, user=Depends(current_user)):
    with db() as c:
        exists = c.execute("SELECT id FROM posts WHERE id=?", (post_id,)).fetchone()
        if not exists:
            raise HTTPException(404, "پوسټ ونه موندل شو.")
        old = c.execute("SELECT id FROM likes WHERE user_id=? AND post_id=?", (user["id"], post_id)).fetchone()
        if old:
            c.execute("DELETE FROM likes WHERE id=?", (old["id"],))
            return {"liked": False, "message": "لایک لرې شو"}
        c.execute("INSERT INTO likes(user_id,post_id) VALUES(?,?)", (user["id"], post_id))
        return {"liked": True, "message": "لایک شو"}

@app.post("/posts/{post_id}/comments")
def add_comment(post_id: int, data: CommentIn, user=Depends(current_user)):
    with db() as c:
        exists = c.execute("SELECT id FROM posts WHERE id=?", (post_id,)).fetchone()
        if not exists:
            raise HTTPException(404, "پوسټ ونه موندل شو.")
        cur = c.execute("INSERT INTO comments(user_id,post_id,content,created_at) VALUES(?,?,?,?)", (user["id"], post_id, data.content.strip(), now()))
        return {"id": cur.lastrowid, "username": user["username"], "content": data.content.strip(), "created_at": now()}

@app.get("/posts/{post_id}/comments")
def get_comments(post_id: int, user=Depends(current_user)):
    with db() as c:
        rows = c.execute('''SELECT comments.id, comments.content, comments.created_at, users.username FROM comments JOIN users ON users.id=comments.user_id WHERE comments.post_id=? ORDER BY comments.id''', (post_id,)).fetchall()
        return [dict(r) for r in rows]
