"""
FastAPI application entry point for DiagnoX.
"""

import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from api.routes import router
from diagno_x.config import settings
from diagno_x.db.database import Database
from diagno_x.rag.knowledge_base import SecurityKnowledgeBase

FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("diagno_x.api")


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application startup and shutdown lifecycle management."""
    logger.info("Initializing DiagnoX Security Architecture...")
    # 1. Initialize SQLite database schemas
    db = Database(str(settings.db_full_path))
    db.init_db()
    logger.info(f"Database initialized at {settings.db_full_path}")

    # 2. Seed and index Security Knowledge Base into ChromaDB
    try:
        kb = SecurityKnowledgeBase()
        count = kb.initialize()
        logger.info(f"Agentic RAG Knowledge Base ready with {count} chunks.")
    except Exception as e:
        logger.warning(f"ChromaDB initialization non-critical notice: {e}")

    yield

    logger.info("Shutting down DiagnoX API services.")


app = FastAPI(
    title="DiagnoX API",
    version="1.0.0",
    description="Autonomous Agent for End-to-End Security Assessment and Vulnerability Verification",
    lifespan=lifespan,
)

# Enable CORS for local interfaces and tooling
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(router, prefix="/api/v1")


@app.get("/health")
async def health_check():
    """Health probe endpoint."""
    return {
        "status": "healthy",
        "service": "DiagnoX Security Agent",
        "version": "1.0.0",
    }


# --- Serve the interactive web console (replaces the Streamlit dashboard) ---
if FRONTEND_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(FRONTEND_DIR)), name="static")

    @app.get("/")
    async def web_console():
        """Serve the DiagnoX single-page web console."""
        return FileResponse(str(FRONTEND_DIR / "index.html"))

