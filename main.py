from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

app = FastAPI(title="PythonPro API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "https://t9265431-a11y.github.io"
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.get("/")
def home():
    return {
        "message": "PythonPro Server is running!",
        "status": "online"
    }

@app.get("/health")
def health():
    return {"status": "ok"}
