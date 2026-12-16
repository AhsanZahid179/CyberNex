"""Administrator authentication: Argon2id hashing, login lockout, login/logout routes and
the `create-admin` CLI command."""
from __future__ import annotations

import getpass
import sys
from datetime import timedelta
from typing import Optional

import click
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from flask import (Blueprint, current_app, flash, redirect, render_template, request, session,
                   url_for)
from flask.cli import with_appcontext
from flask_login import LoginManager, UserMixin, current_user, login_required, login_user, logout_user
from sqlalchemy import func, select

from backend.services import audit
from database.models import Administrator, LoginAttempt, utcnow

MIN_PASSWORD_LENGTH = 12
_hasher = PasswordHasher()  # argon2-cffi defaults: Argon2id
# Verified against when the username does not exist, so response time does not reveal it.
_DUMMY_HASH = _hasher.hash("sentry-ng-dummy-password-for-timing")

bp = Blueprint("auth", __name__)
login_manager = LoginManager()
login_manager.login_view = "auth.login"
login_manager.session_protection = "strong"
login_manager.login_message = None


class AdminUser(UserMixin):
    def __init__(self, admin: Administrator):
        self.id = admin.id
        self.username = admin.username
        self._active = admin.is_active

    @property
    def is_active(self):
        return self._active


@login_manager.user_loader
def _load_user(user_id: str) -> Optional[AdminUser]:
    if not user_id.isdigit():
        return None
    with current_app.extensions["sentry_db"].session() as s:
        admin = s.get(Administrator, int(user_id))
        return AdminUser(admin) if admin and admin.is_active else None


@login_manager.unauthorized_handler
def _unauthorized():
    if request.path.startswith("/api/"):
        return {"error": "authentication required"}, 401
    return redirect(url_for("auth.login"))


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(stored_hash: str, password: str) -> bool:
    try:
        return _hasher.verify(stored_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def _as_aware(dt):
    # SQLite drops tzinfo on read; values are always stored as UTC.
    from datetime import timezone
    return dt if dt is None or dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _ip_blocked(s, client_ip: str) -> bool:
    cfg = current_app.config
    since = utcnow() - timedelta(minutes=cfg["LOGIN_WINDOW_MINUTES"])
    failures = s.scalar(select(func.count()).select_from(LoginAttempt).where(
        LoginAttempt.client_ip == client_ip, LoginAttempt.success.is_(False), LoginAttempt.created_at >= since))
    return failures >= cfg["LOGIN_MAX_FAILURES_PER_IP"]


GENERIC_FAILURE = "Invalid username or password."


@bp.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("pages.dashboard"))
    if request.method == "GET":
        return render_template("login.html")

    cfg = current_app.config
    username = (request.form.get("username") or "").strip()[:64]
    password = request.form.get("password") or ""
    client_ip = request.remote_addr or "unknown"

    with current_app.extensions["sentry_db"].session() as s:
        if _ip_blocked(s, client_ip):
            audit.record(s, "auth", "login_blocked_ip", target=username, actor_name=username or "anonymous")
            flash("Too many failed attempts from this address. Try again later.", "error")
            return render_template("login.html"), 429

        admin = s.scalar(select(Administrator).where(Administrator.username == username)) if username else None
        now = utcnow()
        if admin is not None and admin.locked_until is not None and _as_aware(admin.locked_until) > now:
            verify_password(_DUMMY_HASH, password)
            s.add(LoginAttempt(username=username, client_ip=client_ip, success=False))
            audit.record(s, "auth", "login_while_locked", target=username, actor_name=username)
            flash("This account is temporarily locked after repeated failures.", "error")
            return render_template("login.html"), 429

        ok = verify_password(admin.password_hash if admin else _DUMMY_HASH, password) \
            and admin is not None and admin.is_active
        s.add(LoginAttempt(username=username, client_ip=client_ip, success=ok))

        if not ok:
            if admin is not None:
                admin.failed_attempts += 1
                if admin.failed_attempts >= cfg["LOGIN_MAX_FAILURES_PER_USER"]:
                    admin.locked_until = now + timedelta(minutes=cfg["LOGIN_LOCK_MINUTES"])
                    admin.failed_attempts = 0
                    audit.record(s, "auth", "account_locked", target=username, actor_name=username)
            audit.record(s, "auth", "login_failed", target=username or None, actor_name=username or "anonymous")
            flash(GENERIC_FAILURE, "error")
            return render_template("login.html"), 401

        admin.failed_attempts = 0
        admin.locked_until = None
        admin.last_login_at = now
        if _hasher.check_needs_rehash(admin.password_hash):
            admin.password_hash = hash_password(password)
        session.clear()  # drop any pre-login session state (fixation)
        session.permanent = True
        user = AdminUser(admin)
        login_user(user, remember=False)
        audit.record(s, "auth", "login_success", target=username, actor=user)
    return redirect(url_for("pages.dashboard"))


@bp.route("/logout", methods=["POST"])
@login_required
def logout():
    with current_app.extensions["sentry_db"].session() as s:
        audit.record(s, "auth", "logout", target=current_user.username)
    logout_user()
    session.clear()
    return redirect(url_for("auth.login"))


@click.command("create-admin")
@with_appcontext
@click.argument("username")
@click.option("--password-stdin", is_flag=True, help="Read the password from standard input.")
def create_admin_command(username: str, password_stdin: bool):
    """Create a development administrator account (password is never taken from argv)."""
    from flask import current_app as app
    if not username.isidentifier() or len(username) > 64:
        raise click.ClickException("username must be letters, digits or underscores (max 64)")
    if password_stdin:
        password = sys.stdin.readline().rstrip("\n")
    else:
        password = getpass.getpass("Password: ")
        if password != getpass.getpass("Repeat password: "):
            raise click.ClickException("passwords do not match")
    if len(password) < MIN_PASSWORD_LENGTH:
        raise click.ClickException(f"password must be at least {MIN_PASSWORD_LENGTH} characters")
    with app.extensions["sentry_db"].session() as s:
        if s.scalar(select(Administrator).where(Administrator.username == username)):
            raise click.ClickException("administrator already exists")
        s.add(Administrator(username=username, password_hash=hash_password(password)))
        audit.record(s, "auth", "admin_created", target=username, actor_name="cli")
    click.echo(f"Administrator '{username}' created.")
