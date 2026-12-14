"""ASGI entry point for uvicorn api_server:app."""

from ai_shield.api.api_server import app

__all__ = ["app"]
