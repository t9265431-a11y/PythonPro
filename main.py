
import os
from datetime import datetime, timedelta, timezone

import jwt
from pwdlib import PasswordHash
from fastapi import FastAPI, HTTPException, Depends
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import (
    create_engine, String, Integer, DateTime,
    ForeignKey, select
)
from sqlalchemy.orm import (
    DeclarativeBase, Mapped, mapped_column,
    sessionmaker, Session
)

# ---------------- CONFIG ----------------

DATABASE_URL = os.getenv("DATABASE_URL")
SECRET_KEY = os.getenv("SECRET_KEY")

if not DATABASE_URL:
    raise RuntimeError("DATABASE_URL is missing")

if not SECRET_KEY:
    raise RuntimeError("SECRET_KEY is missing")

if DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = DATABASE_URL.replace(
        "postgres://", "postgresql+psycopg://", 1
    )
elif DATABASE_URL.startswith("postgresql://"):
    DATABASE_URL = DATABASE_URL.replace(
        "postgresql://", "postgresql+psycopg://", 1
    )

engine = create_engine(
    DATABASE_URL,
    pool_pre_ping=True
)

SessionLocal = sessionmaker(
    bind=engine,
    autoflush=False,
    expire_on_commit=False
)

password_hash = PasswordHash.recommended()
security = HTTPBearer()

app = FastAPI(title="PythonPro API", version="1.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "https://t9265431-a11y.github.io"
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ---------------- DATABASE ----------------

class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(
        Integer, primary_key=True
    )
    username: Mapped[str] = mapped_column(
        String(30), unique=True, index=True
    )
    email: Mapped[str] = mapped_column(
        String(255), unique=True, index=True
    )
    password: Mapped[str] = mapped_column(String(255))
    xp: Mapped[int] = mapped_column(
        Integer, default=0
    )
    level: Mapped[int] = mapped_column(
        Integer, default=1
    )
    completed_lessons: Mapped[int] = mapped_column(
        Integer, default=0
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc)
    )


class QuizResult(Base):
    __tablename__ = "quiz_results"

    id: Mapped[int] = mapped_column(
        Integer, primary_key=True
    )
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id"), index=True
    )
    quiz_name: Mapped[str] = mapped_column(String(100))
    score: Mapped[int] = mapped_column(Integer)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc)
    )


@app.on_event("startup")
def startup():
    Base.metadata.create_all(bind=engine)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


# ---------------- SCHEMAS ----------------

class RegisterData(BaseModel):
    username: str = Field(min_length=3, max_length=30)
    email: EmailStr
    password: str = Field(min_length=10, max_length=128)


class LoginData(BaseModel):
    email: EmailStr
    password: str


class ProgressData(BaseModel):
    xp: int = Field(ge=0, le=1000000)
    completed_lessons: int = Field(ge=0, le=10000)


class QuizData(BaseModel):
    quiz_name: str = Field(min_length=1, max_length=100)
    score: int = Field(ge=0, le=100)


# ---------------- AUTH ----------------

def create_token(user_id: int):
    now = datetime.now(timezone.utc)
    payload = {
        "sub": str(user_id),
        "iat": now,
        "exp": now + timedelta(days=7)
    }
    return jwt.encode(payload, SECRET_KEY, algorithm="HS256")


def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(security),
    db: Session = Depends(get_db)
):
    try:
        payload = jwt.decode(
            credentials.credentials,
            SECRET_KEY,
            algorithms=["HS256"]
        )
        user_id = int(payload["sub"])
    except Exception:
        raise HTTPException(
            status_code=401,
            detail="Invalid or expired token"
        )

    user = db.get(User, user_id)
    if not user:
        raise HTTPException(status_code=401, detail="User not found")

    return user


# ---------------- ROUTES ----------------

@app.get("/")
def home():
    return {
        "message": "PythonPro Server is running!",
        "status": "online"
    }


@app.get("/health")
def health(db: Session = Depends(get_db)):
    db.execute(select(1))
    return {
        "status": "ok",
        "database": "connected"
    }


@app.post("/auth/register")
def register(data: RegisterData, db: Session = Depends(get_db)):
    username = data.username.strip()
    email = str(data.email).lower()

    if not username:
        raise HTTPException(400, "Invalid username")

    existing = db.scalar(
        select(User).where(
            (User.username == username) | (User.email == email)
        )
    )

    if existing:
        raise HTTPException(
            status_code=409,
            detail="Username or email already exists"
        )

    user = User(
        username=username,
        email=email,
        password=password_hash.hash(data.password)
    )

    db.add(user)
    db.commit()
    db.refresh(user)

    return {
        "message": "Account created",
        "user_id": user.id,
        "username": user.username
    }


@app.post("/auth/login")
def login(data: LoginData, db: Session = Depends(get_db)):
    email = str(data.email).lower()

    user = db.scalar(
        select(User).where(User.email == email)
    )

    if not user or not password_hash.verify(
        data.password, user.password
    ):
        raise HTTPException(
            status_code=401,
            detail="Incorrect email or password"
        )

    return {
        "access_token": create_token(user.id),
        "token_type": "bearer"
    }


@app.get("/me")
def profile(user: User = Depends(get_current_user)):
    return {
        "id": user.id,
        "username": user.username,
        "email": user.email,
        "xp": user.xp,
        "level": user.level,
        "completed_lessons": user.completed_lessons
    }


@app.get("/progress")
def get_progress(user: User = Depends(get_current_user)):
    return {
        "xp": user.xp,
        "level": user.level,
        "completed_lessons": user.completed_lessons
    }


@app.put("/progress")
def save_progress(
    data: ProgressData,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    user.xp = data.xp
    user.completed_lessons = data.completed_lessons
    user.level = max(1, (data.xp // 100) + 1)

    db.commit()

    return {
        "message": "Progress saved",
        "xp": user.xp,
        "level": user.level,
        "completed_lessons": user.completed_lessons
    }


@app.post("/quizzes/results")
def save_quiz(
    data: QuizData,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    result = QuizResult(
        user_id=user.id,
        quiz_name=data.quiz_name,
        score=data.score
    )

    db.add(result)
    db.commit()

    return {"message": "Quiz result saved"}


@app.get("/quizzes/results")
def quiz_history(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    results = db.scalars(
        select(QuizResult)
        .where(QuizResult.user_id == user.id)
        .order_by(QuizResult.created_at.desc())
    ).all()

    return [
        {
            "quiz_name": r.quiz_name,
            "score": r.score,
            "created_at": r.created_at
        }
        for r in results
    ]
