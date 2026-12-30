from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from app.database.database import engine
from app.database.database import Base
import app.database.models

from app.api.iocs import router as ioc_router
from app.api.ingestion import router as ingestion_router
from app.api.research import router as research_router
from app.api.analysis import router as analysis_router
from app.api.auth import router as auth_router

Base.metadata.create_all(bind=engine)

app = FastAPI(
    title="CTIP API",
    description=(
        "AI-Powered Cyber Threat Intelligence Platform for threat "
        "collection, correlation, risk analysis and proactive cyber defense."
    ),
    version="0.2.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(ioc_router)
app.include_router(ingestion_router)
app.include_router(research_router)
app.include_router(analysis_router)
app.include_router(auth_router)


@app.get("/")
def root():
    return {
        "project": "CTIP",
        "full_name": "AI-Powered Cyber Threat Intelligence Platform",
        "version": "0.2.0",
        "status": "running",
    }


@app.get("/health")
def health_check():
    return {
        "status": "healthy"
    }