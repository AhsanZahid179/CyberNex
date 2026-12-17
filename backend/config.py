"""Backend configuration, loaded from environment variables (optionally via a local .env).

The application refuses to start without a strong SENTRY_SECRET_KEY, and refuses a
controller API address that is not on the loopback interface.
"""
from __future__ import annotations

import ipaddress
import os
from datetime import timedelta
from urllib.parse import urlparse

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class ConfigError(RuntimeError):
    pass


def _env_bool(name: str, default: bool) -> bool:
    value = os.environ.get(name)
    if value is None:
        return default
    return value.strip().lower() in ("1", "true", "yes", "on")


def _require_loopback(url: str) -> str:
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ConfigError("SENTRY_CONTROLLER_API must be an http(s) URL")
    host = parsed.hostname
    if host != "localhost":
        try:
            if not ipaddress.ip_address(host).is_loopback:
                raise ConfigError("SENTRY_CONTROLLER_API must point to a loopback address")
        except ValueError as exc:
            raise ConfigError("SENTRY_CONTROLLER_API host must be localhost or a loopback IP") from exc
    return url.rstrip("/")


def load_config(overrides: dict | None = None) -> dict:
    try:
        from dotenv import load_dotenv
        load_dotenv(os.path.join(PROJECT_ROOT, ".env"), override=False)
    except ImportError:
        pass

    db_path = os.environ.get("SENTRY_DB_PATH") or os.path.join(PROJECT_ROOT, "instance", "sentry.db")
    cfg = {
        "SECRET_KEY": os.environ.get("SENTRY_SECRET_KEY", ""),
        "SENTRY_DB_PATH": db_path,
        "SENTRY_DB_URL": None,  # tests may pass a URL directly
        "SENTRY_CONTROLLER_API": os.environ.get("SENTRY_CONTROLLER_API", "http://127.0.0.1:8081"),
        "SENTRY_CONTROLLER_TOKEN": os.environ.get("SENTRY_CONTROLLER_TOKEN", ""),
        "SESSION_COOKIE_HTTPONLY": True,
        "SESSION_COOKIE_SAMESITE": "Strict",
        "SESSION_COOKIE_SECURE": _env_bool("SENTRY_COOKIE_SECURE", False),
        "SESSION_COOKIE_NAME": "sentry_session",
        # Signed out after SENTRY_IDLE_MINUTES without user activity (background dashboard
        # refreshes do not count) and, in any case, SENTRY_SESSION_MAX_HOURS after sign-in.
        "SESSION_IDLE_SECONDS": int(float(os.environ.get("SENTRY_IDLE_MINUTES", "15")) * 60),
        "SESSION_MAX_SECONDS": int(float(os.environ.get("SENTRY_SESSION_MAX_HOURS", "8")) * 3600),
        "PERMANENT_SESSION_LIFETIME": timedelta(hours=float(os.environ.get("SENTRY_SESSION_MAX_HOURS", "8"))),
        "REMEMBER_COOKIE_DURATION": timedelta(seconds=0),
        "WTF_CSRF_TIME_LIMIT": None,  # token lives as long as the session
        "MAX_CONTENT_LENGTH": 64 * 1024,
        "LOGIN_MAX_FAILURES_PER_USER": 5,
        "LOGIN_MAX_FAILURES_PER_IP": 20,
        "LOGIN_WINDOW_MINUTES": 15,
        "LOGIN_LOCK_MINUTES": 15,
    }
    cfg.update(overrides or {})

    if not 60 <= cfg["SESSION_IDLE_SECONDS"] <= 24 * 3600 or not 300 <= cfg["SESSION_MAX_SECONDS"] <= 7 * 24 * 3600:
        raise ConfigError("SENTRY_IDLE_MINUTES must be 1-1440 and SENTRY_SESSION_MAX_HOURS 0.1-168.")
    if len(cfg["SECRET_KEY"]) < 32:
        raise ConfigError("SENTRY_SECRET_KEY must be set (at least 32 characters). See .env.example.")
    cfg["SENTRY_CONTROLLER_API"] = _require_loopback(cfg["SENTRY_CONTROLLER_API"])
    return cfg
