"""
DiagnoX Configuration Module.

Loads configuration from config.yaml and environment variables using
pydantic-settings. Environment variables take precedence over YAML values.
"""

import os
from pathlib import Path
from typing import Any, Optional

import yaml
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


# Project root directory (where config.yaml lives)
PROJECT_ROOT = Path(__file__).resolve().parent.parent


def _load_yaml_config() -> dict[str, Any]:
    """Load configuration from config.yaml in the project root.

    Returns:
        Dictionary of configuration values from YAML, flattened for settings.
    """
    config_path = PROJECT_ROOT / "config.yaml"
    if not config_path.exists():
        return {}

    with open(config_path, "r", encoding="utf-8") as f:
        raw = yaml.safe_load(f) or {}

    # Flatten nested YAML structure into settings-compatible keys
    flat: dict[str, Any] = {}

    # Agent settings
    agent = raw.get("agent", {})
    if "max_iterations" in agent:
        flat["max_iterations"] = agent["max_iterations"]
    if "max_requests_per_scan" in agent:
        flat["max_requests_per_scan"] = agent["max_requests_per_scan"]
    if "request_delay_ms" in agent:
        flat["request_delay_ms"] = agent["request_delay_ms"]
    if "timeout_seconds" in agent:
        flat["timeout_seconds"] = agent["timeout_seconds"]
    if "destructive_testing" in agent:
        flat["destructive_testing"] = agent["destructive_testing"]
    if "require_human_approval" in agent:
        flat["require_approval"] = agent["require_human_approval"]

    # LLM settings
    llm = raw.get("llm", {})
    if "model" in llm:
        flat["llm_model"] = llm["model"]
    if "temperature" in llm:
        flat["llm_temperature"] = llm["temperature"]
    if "max_tokens" in llm:
        flat["llm_max_tokens"] = llm["max_tokens"]

    # RAG settings
    rag = raw.get("rag", {})
    if "top_k" in rag:
        flat["rag_top_k"] = rag["top_k"]
    if "collection_name" in rag:
        flat["rag_collection_name"] = rag["collection_name"]
    if "chunk_size" in rag:
        flat["rag_chunk_size"] = rag["chunk_size"]
    if "chunk_overlap" in rag:
        flat["rag_chunk_overlap"] = rag["chunk_overlap"]

    # Database path
    db = raw.get("database", {})
    if "path" in db:
        flat["db_path"] = db["path"]

    # Chroma path
    chroma = raw.get("chroma", {})
    if "path" in chroma:
        flat["chroma_path"] = chroma["path"]

    # Scanning settings
    scanning = raw.get("scanning", {})
    if "categories" in scanning:
        flat["scan_categories"] = scanning["categories"]
    if "severity_levels" in scanning:
        flat["severity_levels"] = scanning["severity_levels"]

    # Reporting settings
    reporting = raw.get("reporting", {})
    if "output_dir" in reporting:
        flat["report_output_dir"] = reporting["output_dir"]
    if "format" in reporting:
        flat["report_format"] = reporting["format"]

    # API settings
    api = raw.get("api", {})
    if "host" in api:
        flat["api_host"] = api["host"]
    if "port" in api:
        flat["api_port"] = api["port"]

    return flat


# Load YAML config once at module level
_yaml_config = _load_yaml_config()


class Settings(BaseSettings):
    """DiagnoX application settings.

    Configuration is loaded with the following precedence (highest first):
    1. Environment variables (prefixed with DIAGNOX_ where applicable)
    2. .env file values
    3. config.yaml values
    4. Default values defined here
    """

    model_config = SettingsConfigDict(
        env_file=str(PROJECT_ROOT / ".env"),
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # --- API Keys ---
    google_api_key: str = Field(
        default="",
        description="Google Gemini API key for LLM access",
    )

    # --- Application ---
    env: str = Field(
        default=_yaml_config.get("env", "development"),
        alias="DIAGNOX_ENV",
        description="Application environment (development, staging, production)",
    )
    log_level: str = Field(
        default=_yaml_config.get("log_level", "INFO"),
        alias="DIAGNOX_LOG_LEVEL",
        description="Logging level",
    )

    # --- Agent ---
    max_iterations: int = Field(
        default=_yaml_config.get("max_iterations", 10),
        alias="DIAGNOX_MAX_ITERATIONS",
        description="Maximum agent loop iterations per scan",
    )
    max_requests_per_scan: int = Field(
        default=_yaml_config.get("max_requests_per_scan", 500),
        alias="DIAGNOX_MAX_REQUESTS_PER_SCAN",
        description="Maximum HTTP requests per scan",
    )
    request_delay_ms: int = Field(
        default=_yaml_config.get("request_delay_ms", 100),
        description="Delay between requests in milliseconds",
    )
    timeout_seconds: int = Field(
        default=_yaml_config.get("timeout_seconds", 30),
        description="Request timeout in seconds",
    )

    # --- Safety ---
    destructive_testing: bool = Field(
        default=_yaml_config.get("destructive_testing", False),
        alias="DIAGNOX_DESTRUCTIVE_TESTING",
        description="Whether to allow destructive test payloads",
    )
    require_approval: bool = Field(
        default=_yaml_config.get("require_approval", True),
        alias="DIAGNOX_REQUIRE_APPROVAL",
        description="Whether to require human approval for high-risk actions",
    )

    # --- Database ---
    db_path: str = Field(
        default=_yaml_config.get("db_path", "data/diagnox.db"),
        alias="DIAGNOX_DB_PATH",
        description="Path to SQLite database file",
    )

    # --- ChromaDB ---
    chroma_path: str = Field(
        default=_yaml_config.get("chroma_path", "data/chroma_db"),
        alias="DIAGNOX_CHROMA_PATH",
        description="Path to ChromaDB persistence directory",
    )

    # --- API Server ---
    api_host: str = Field(
        default=_yaml_config.get("api_host", "127.0.0.1"),
        alias="API_HOST",
        description="FastAPI server host",
    )
    api_port: int = Field(
        default=_yaml_config.get("api_port", 8000),
        alias="API_PORT",
        description="FastAPI server port",
    )

    # --- LLM ---
    llm_model: str = Field(
        default=_yaml_config.get("llm_model", "gemini-3.5-flash-lite"),
        description="LLM model name",
    )
    llm_temperature: float = Field(
        default=_yaml_config.get("llm_temperature", 0.1),
        description="LLM temperature for generation",
    )
    llm_max_tokens: int = Field(
        default=_yaml_config.get("llm_max_tokens", 8192),
        description="Maximum tokens for LLM generation",
    )

    # --- RAG ---
    rag_top_k: int = Field(
        default=_yaml_config.get("rag_top_k", 5),
        description="Number of RAG results to retrieve",
    )
    rag_collection_name: str = Field(
        default=_yaml_config.get("rag_collection_name", "security_knowledge"),
        description="ChromaDB collection name",
    )
    rag_chunk_size: int = Field(
        default=_yaml_config.get("rag_chunk_size", 1000),
        description="Text chunk size for RAG documents",
    )
    rag_chunk_overlap: int = Field(
        default=_yaml_config.get("rag_chunk_overlap", 200),
        description="Overlap between text chunks",
    )

    # --- Scanning ---
    scan_categories: list[str] = Field(
        default=_yaml_config.get("scan_categories", [
            "broken_access_control",
            "auth_weaknesses",
            "sql_injection",
            "security_misconfiguration",
            "info_exposure",
        ]),
        description="Vulnerability categories to scan for",
    )
    severity_levels: list[str] = Field(
        default=_yaml_config.get("severity_levels", [
            "critical", "high", "medium", "low", "informational",
        ]),
        description="Valid severity levels",
    )

    # --- Reporting ---
    report_output_dir: str = Field(
        default=_yaml_config.get("report_output_dir", "reports"),
        description="Directory for generated reports",
    )
    report_format: str = Field(
        default=_yaml_config.get("report_format", "markdown"),
        description="Report output format",
    )

    @property
    def db_full_path(self) -> Path:
        """Get the full absolute path to the database file."""
        path = Path(self.db_path)
        if not path.is_absolute():
            path = PROJECT_ROOT / path
        return path

    @property
    def chroma_full_path(self) -> Path:
        """Get the full absolute path to the ChromaDB directory."""
        path = Path(self.chroma_path)
        if not path.is_absolute():
            path = PROJECT_ROOT / path
        return path

    @property
    def report_full_path(self) -> Path:
        """Get the full absolute path to the reports directory."""
        path = Path(self.report_output_dir)
        if not path.is_absolute():
            path = PROJECT_ROOT / path
        return path


# Singleton settings instance
settings = Settings()
