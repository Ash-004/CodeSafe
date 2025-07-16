import os
import logging
from pathlib import Path
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from dotenv import load_dotenv

# ---------------------------------------------------------------------------
# Load environment variables BEFORE importing any submodules that rely on them
# ---------------------------------------------------------------------------

# Support running from any working directory by resolving the .env file that
# lives next to this main.py (i.e. `<repo>/backend/.env`).
backend_dir = Path(__file__).resolve().parent
env_path = backend_dir / ".env"
# If a root-level .env also exists we still prefer the backend one because that
# is where the project stores its secrets. `override=False` keeps any variables
# already in the process environment untouched.
load_dotenv(dotenv_path=env_path, override=False, verbose=True)

# ---------------------------------------------------------------------------
# Logging setup – do this after env load so that DEBUG levels from env apply
# ---------------------------------------------------------------------------
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)
logger.info("Loaded environment file from %s", env_path)
logger.info("GITHUB_CLIENT_ID: %s", os.environ.get("GITHUB_CLIENT_ID"))
logger.info("FRONTEND_URL: %s", os.environ.get("FRONTEND_URL"))

# ---------------------------------------------------------------------------
# Now we can safely import sub-modules that access env vars
# ---------------------------------------------------------------------------
from .repositories.api import router as repositories_router

# ---------------------------------------------------------------------------
# FastAPI application factory
# ---------------------------------------------------------------------------
app = FastAPI(
    title="CodeSafe API",
    description="API for CodeSafe security scanning platform",
    version="0.1.0",
)

# CORS settings
origins = [
    "http://localhost:3000",
    "http://localhost:3001",
    "http://localhost:3002",
]
frontend_env = os.environ.get("FRONTEND_URL")
if frontend_env:
    origins.append(frontend_env)

app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(repositories_router)

# ---------------------------------------------------------------------------
# Health / root endpoints
# ---------------------------------------------------------------------------
@app.get("/")
async def root():
    return {"message": "Welcome to CodeSafe API"}

@app.get("/health")
async def health():
    return {"status": "ok"}

# ---------------------------------------------------------------------------
# Global error handler
# ---------------------------------------------------------------------------
@app.exception_handler(Exception)
async def global_exception_handler(request, exc):
    logger.error("Unhandled exception: %s", str(exc))
    return JSONResponse(status_code=500, content={"message": "Internal server error", "detail": str(exc)})

# ---------------------------------------------------------------------------
# Entry point for `python -m backend.main`
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    import uvicorn

    host = os.getenv("HOST", "0.0.0.0")
    port = int(os.getenv("PORT", "8000"))
    uvicorn.run("backend.main:app", host=host, port=port, reload=False) 