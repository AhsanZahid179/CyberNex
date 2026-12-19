"""SENTRY-NG backend application factory.

Run (development):
    flask --app backend.app init-db
    flask --app backend.app create-admin <username>
    flask --app backend.app run --host 127.0.0.1 --port 5000
"""
from __future__ import annotations

import logging
import os

import click
from flask import Flask, jsonify, render_template, request
from flask_wtf.csrf import CSRFError, CSRFProtect

from backend.authentication.auth import (bp as auth_bp, create_admin_command, enforce_session_timeouts,
                                         login_manager)
from backend.config import PROJECT_ROOT, load_config
from backend.routes.api import bp as api_bp
from backend.routes.demo import bp as demo_bp
from backend.routes.pages import bp as pages_bp
from backend.services.controller_client import ControllerClient
from database.database import Database, sqlite_url

csrf = CSRFProtect()

CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
       "connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; "
       "form-action 'self'; frame-ancestors 'none'; "
       # Live Demo page: the Rydex website, relayed from the lab on loopback (network/site_gateway.py)
       "frame-src http://127.0.0.1:8080 http://localhost:8080")


def create_app(overrides: dict | None = None) -> Flask:
    app = Flask(__name__,
                template_folder=os.path.join(PROJECT_ROOT, "frontend", "templates"),
                static_folder=os.path.join(PROJECT_ROOT, "frontend", "static"))
    app.config.update(load_config(overrides))
    app.logger.setLevel(logging.INFO)

    db = Database(app.config["SENTRY_DB_URL"] or sqlite_url(app.config["SENTRY_DB_PATH"]))
    db.init_schema()
    app.extensions["sentry_db"] = db
    app.extensions["sentry_controller"] = ControllerClient(app.config["SENTRY_CONTROLLER_API"],
                                                           app.config["SENTRY_CONTROLLER_TOKEN"])

    csrf.init_app(app)
    login_manager.init_app(app)
    app.before_request(enforce_session_timeouts)
    app.register_blueprint(auth_bp)
    app.register_blueprint(pages_bp)
    app.register_blueprint(api_bp)
    app.register_blueprint(demo_bp)
    app.cli.add_command(create_admin_command)

    @app.cli.command("init-db")
    def init_db_command():
        """Create tables and default settings (idempotent)."""
        db.init_schema()
        click.echo("Database ready.")

    @app.after_request
    def security_headers(resp):
        resp.headers["Content-Security-Policy"] = CSP
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        if not request.path.startswith("/static/"):
            resp.headers["Cache-Control"] = "no-store"
        return resp

    def _error(status, message):
        if request.path.startswith("/api/"):
            return jsonify({"error": message}), status
        return render_template("error.html", status=status, message=message), status

    @app.errorhandler(CSRFError)
    def csrf_error(_e):
        return _error(400, "Security token missing or expired. Reload the page and try again.")

    @app.errorhandler(404)
    def not_found(_e):
        return _error(404, "Not found.")

    @app.errorhandler(405)
    def not_allowed(_e):
        return _error(405, "Method not allowed.")

    @app.errorhandler(413)
    def too_large(_e):
        return _error(413, "Request too large.")

    @app.errorhandler(Exception)
    def unhandled(e):
        from werkzeug.exceptions import HTTPException
        if isinstance(e, HTTPException):
            return _error(e.code or 500, e.description or "Error.")
        app.logger.exception("Unhandled error on %s %s", request.method, request.path)
        return _error(500, "Internal error. The details were logged on the server.")

    return app
