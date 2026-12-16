"""SQLAlchemy models for SENTRY-NG.

Conventions
* All timestamps are timezone-aware UTC.
* OpenFlow DPIDs and cookies are 64-bit unsigned; SQLite integers are signed 64-bit, so they
  are stored as 16-digit lowercase hex strings.
* Policies are soft-deleted (`deleted_at`) so incidents keep a valid reference to the policy
  that caused them; every policy change is snapshotted in `policy_history`.
* JSON payloads are stored as TEXT and only ever produced by the application.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import (Boolean, DateTime, Float, ForeignKey, Index, Integer, String, Text,
                        UniqueConstraint)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

SCHEMA_VERSION = 1


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    pass


class Administrator(Base):
    __tablename__ = "administrators"
    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    failed_attempts: Mapped[int] = mapped_column(Integer, default=0)
    locked_until: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    last_login_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class LoginAttempt(Base):
    __tablename__ = "login_attempts"
    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(64))
    client_ip: Mapped[str] = mapped_column(String(45))
    success: Mapped[bool] = mapped_column(Boolean)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    __table_args__ = (
        Index("ix_login_attempts_user_time", "username", "created_at"),
        Index("ix_login_attempts_ip_time", "client_ip", "created_at"),
    )


class SecurityPolicy(Base):
    __tablename__ = "security_policies"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(80))
    target: Mapped[str] = mapped_column(String(32))
    metric: Mapped[str] = mapped_column(String(40))
    threshold: Mapped[float] = mapped_column(Float)
    duration_seconds: Mapped[int] = mapped_column(Integer)
    response: Mapped[str] = mapped_column(String(24))
    block_duration_seconds: Mapped[Optional[int]] = mapped_column(Integer)
    rate_limit_kbps: Mapped[Optional[int]] = mapped_column(Integer)
    warning_ratio: Mapped[float] = mapped_column(Float, default=0.8)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    origin: Mapped[str] = mapped_column(String(16), default="builder")  # builder | intent
    intent_text: Mapped[Optional[str]] = mapped_column(Text)
    created_by: Mapped[Optional[int]] = mapped_column(ForeignKey("administrators.id"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)
    deleted_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    version: Mapped[int] = mapped_column(Integer, default=1)

    history: Mapped[list["PolicyHistory"]] = relationship(back_populates="policy",
                                                          order_by="PolicyHistory.version")

    POLICY_FIELDS = ("name", "target", "metric", "threshold", "duration_seconds", "response",
                     "block_duration_seconds", "rate_limit_kbps", "warning_ratio", "enabled")

    def as_policy(self) -> dict:
        """The validator-shaped dict (plus id) used by the engines."""
        data = {f: getattr(self, f) for f in self.POLICY_FIELDS}
        if float(data["threshold"]).is_integer():
            data["threshold"] = int(data["threshold"])
        data["id"] = self.id
        return data


class PolicyHistory(Base):
    __tablename__ = "policy_history"
    id: Mapped[int] = mapped_column(primary_key=True)
    policy_id: Mapped[int] = mapped_column(ForeignKey("security_policies.id"), index=True)
    version: Mapped[int] = mapped_column(Integer)
    change_type: Mapped[str] = mapped_column(String(16))  # created|updated|enabled|disabled|deleted
    snapshot: Mapped[str] = mapped_column(Text)  # JSON of the policy after the change
    changed_by: Mapped[Optional[int]] = mapped_column(ForeignKey("administrators.id"))
    changed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    policy: Mapped[SecurityPolicy] = relationship(back_populates="history")
    __table_args__ = (UniqueConstraint("policy_id", "version"),)


class NetworkDevice(Base):
    __tablename__ = "network_devices"
    id: Mapped[int] = mapped_column(primary_key=True)
    dpid: Mapped[str] = mapped_column(String(16), unique=True)  # hex
    name: Mapped[Optional[str]] = mapped_column(String(32))
    status: Mapped[str] = mapped_column(String(16), default="unknown")  # connected|disconnected
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_seen: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))


class NetworkHost(Base):
    __tablename__ = "network_hosts"
    id: Mapped[int] = mapped_column(primary_key=True)
    mac: Mapped[str] = mapped_column(String(17), unique=True)
    ip: Mapped[Optional[str]] = mapped_column(String(45), index=True)
    device_id: Mapped[Optional[int]] = mapped_column(ForeignKey("network_devices.id"))
    port_no: Mapped[Optional[int]] = mapped_column(Integer)
    host_id: Mapped[Optional[str]] = mapped_column(String(32))  # matched lab host id, if any
    last_seen: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))


class TrafficStatistic(Base):
    __tablename__ = "traffic_statistics"
    id: Mapped[int] = mapped_column(primary_key=True)
    recorded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    measurement_source: Mapped[str] = mapped_column(String(16))  # switch_measured|server_reported
    dpid: Mapped[Optional[str]] = mapped_column(String(16))
    src_ip: Mapped[Optional[str]] = mapped_column(String(45))
    dst_ip: Mapped[Optional[str]] = mapped_column(String(45))
    metric: Mapped[str] = mapped_column(String(40))
    value: Mapped[float] = mapped_column(Float)
    interval_seconds: Mapped[float] = mapped_column(Float)
    complete: Mapped[bool] = mapped_column(Boolean, default=True)
    __table_args__ = (Index("ix_traffic_src_time", "src_ip", "recorded_at"),)


class SecurityIncident(Base):
    __tablename__ = "security_incidents"
    id: Mapped[int] = mapped_column(primary_key=True)
    opened_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    closed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    source_ip: Mapped[str] = mapped_column(String(45), index=True)
    destination_ip: Mapped[Optional[str]] = mapped_column(String(45))
    policy_id: Mapped[Optional[int]] = mapped_column(ForeignKey("security_policies.id"))
    threat_level: Mapped[str] = mapped_column(String(16))  # warning|critical
    detection_method: Mapped[str] = mapped_column(String(32))
    metric: Mapped[str] = mapped_column(String(40))
    observed_value: Mapped[float] = mapped_column(Float)
    threshold: Mapped[float] = mapped_column(Float)
    sustained_seconds: Mapped[float] = mapped_column(Float, default=0)
    decision: Mapped[str] = mapped_column(String(16))
    guard: Mapped[Optional[str]] = mapped_column(String(32))
    explanation: Mapped[str] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(16), default="open")  # open|mitigated|suppressed|recovered|closed
    recovery_result: Mapped[Optional[str]] = mapped_column(Text)
    mitigations: Mapped[list["MitigationAction"]] = relationship(back_populates="incident")


class MitigationAction(Base):
    __tablename__ = "mitigation_actions"
    id: Mapped[int] = mapped_column(primary_key=True)
    incident_id: Mapped[Optional[int]] = mapped_column(ForeignKey("security_incidents.id"), index=True)
    origin: Mapped[str] = mapped_column(String(16))  # automatic|manual
    kind: Mapped[str] = mapped_column(String(24))  # temporary_block|rate_limit
    source_ip: Mapped[str] = mapped_column(String(45), index=True)
    switch_name: Mapped[Optional[str]] = mapped_column(String(32))
    dpid: Mapped[Optional[str]] = mapped_column(String(16))
    duration_seconds: Mapped[Optional[int]] = mapped_column(Integer)
    rate_limit_kbps: Mapped[Optional[int]] = mapped_column(Integer)
    requested_by: Mapped[Optional[int]] = mapped_column(ForeignKey("administrators.id"))
    requested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    installed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    released_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    release_reason: Mapped[Optional[str]] = mapped_column(String(32))
    status: Mapped[str] = mapped_column(String(16), default="pending")  # pending|installed|failed|released
    error: Mapped[Optional[str]] = mapped_column(Text)
    incident: Mapped[Optional[SecurityIncident]] = relationship(back_populates="mitigations")
    flow_rules: Mapped[list["FlowRule"]] = relationship(back_populates="mitigation")


class FlowRule(Base):
    __tablename__ = "flow_rules"
    id: Mapped[int] = mapped_column(primary_key=True)
    mitigation_id: Mapped[Optional[int]] = mapped_column(ForeignKey("mitigation_actions.id"), index=True)
    dpid: Mapped[str] = mapped_column(String(16))
    cookie: Mapped[str] = mapped_column(String(16), unique=True)  # hex, SENTRY-NG namespace
    priority: Mapped[int] = mapped_column(Integer)
    table_id: Mapped[int] = mapped_column(Integer, default=0)
    match_json: Mapped[str] = mapped_column(Text)
    actions_json: Mapped[str] = mapped_column(Text)
    installed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    verified_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    removed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    status: Mapped[str] = mapped_column(String(16), default="pending")
    mitigation: Mapped[Optional[MitigationAction]] = relationship(back_populates="flow_rules")


class AuditLog(Base):
    __tablename__ = "audit_logs"
    id: Mapped[int] = mapped_column(primary_key=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    actor_id: Mapped[Optional[int]] = mapped_column(ForeignKey("administrators.id"))
    actor_name: Mapped[str] = mapped_column(String(64))  # username or "system"
    category: Mapped[str] = mapped_column(String(16), index=True)  # auth|policy|mitigation|settings|controller|system
    action: Mapped[str] = mapped_column(String(48))
    target: Mapped[Optional[str]] = mapped_column(String(128))
    details: Mapped[Optional[str]] = mapped_column(Text)  # JSON
    client_ip: Mapped[Optional[str]] = mapped_column(String(45))


class SystemSetting(Base):
    __tablename__ = "system_settings"
    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[str] = mapped_column(Text)  # JSON
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)
    updated_by: Mapped[Optional[int]] = mapped_column(ForeignKey("administrators.id"))
