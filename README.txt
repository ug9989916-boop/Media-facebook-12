SocialConnect Backend (FastAPI + SQLite)

1) Install Python 3.10 or newer.
2) Open terminal in this folder.
3) Install packages:
   pip install -r requirements.txt
4) Start locally:
   uvicorn main:app --reload
5) API documentation:
   http://127.0.0.1:8000/docs

Render deployment:
Build command: pip install -r requirements.txt
Start command: uvicorn main:app --host 0.0.0.0 --port $PORT

Endpoints used by the supplied frontend:
POST /register        JSON {"username":"usman123","password":"12345678"}
POST /login           JSON {"username":"usman123","password":"12345678"}
GET  /posts           Bearer token required
POST /posts           JSON {"content":"Hello"} (Bearer token)
POST /posts           multipart/form-data: content + file (Bearer token)
POST /posts/{id}/like Bearer token
POST /posts/{id}/comments JSON {"content":"Nice"} (Bearer token)

The SQLite database is created automatically as socialconnect.db.
Uploaded media is stored in uploads/.
For a production deployment, set a strong SECRET_KEY environment variable.
