from datetime import datetime, timezone

from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
)
from sqlalchemy.orm import relationship

from backend.database import Base


def utc_now():
    return datetime.now(timezone.utc)


class AnalysisRun(Base):
    __tablename__ = "analysis_runs"

    id = Column(Integer, primary_key=True, index=True)
    run_id = Column(String(50), unique=True, nullable=False, index=True)
    status = Column(String(30), nullable=False, default="RUNNING", index=True)
    events_count = Column(Integer, nullable=False, default=0)
    alerts_count = Column(Integer, nullable=False, default=0)
    incidents_count = Column(Integer, nullable=False, default=0)
    triggered_by = Column(String(100), nullable=True)
    started_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)
    completed_at = Column(DateTime(timezone=True), nullable=True)
    error_message = Column(Text, nullable=True)

    security_events = relationship("SecurityEvent", back_populates="analysis_run")
    alerts = relationship("Alert", back_populates="analysis_run")
    incidents = relationship("Incident", back_populates="analysis_run")


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(100), unique=True, nullable=False, index=True)
    full_name = Column(String(200), nullable=False)
    role = Column(String(50), nullable=False)
    hashed_password = Column(String(255), nullable=False)
    is_active = Column(Boolean, default=True, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)

    security_events = relationship("SecurityEvent", back_populates="created_by_user")
    audit_logs = relationship("AuditLog", back_populates="user")


class SecurityEvent(Base):
    __tablename__ = "security_events"

    id = Column(Integer, primary_key=True, index=True)
    analysis_run_id = Column(Integer, ForeignKey("analysis_runs.id"), nullable=True, index=True)
    timestamp = Column(DateTime(timezone=True), nullable=True, index=True)
    event_type = Column(String(100), nullable=False, index=True)
    source_ip = Column(String(45), nullable=True, index=True)
    username = Column(String(100), nullable=True, index=True)
    destination_ip = Column(String(45), nullable=True)
    protocol = Column(String(50), nullable=True)
    method = Column(String(20), nullable=True)
    path = Column(Text, nullable=True)
    status_code = Column(Integer, nullable=True)
    response_size = Column(Integer, nullable=True)
    status = Column(String(50), nullable=True)
    raw_data = Column(Text, nullable=True)
    created_by = Column(Integer, ForeignKey("users.id"), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)

    analysis_run = relationship("AnalysisRun", back_populates="security_events")
    created_by_user = relationship("User", back_populates="security_events")
    alerts = relationship("Alert", back_populates="event")


class Alert(Base):
    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True, index=True)
    analysis_run_id = Column(Integer, ForeignKey("analysis_runs.id"), nullable=True, index=True)
    source_ip = Column(String(45), nullable=True, index=True)
    attack_type = Column(String(100), nullable=False, index=True)
    risk_score = Column(Integer, nullable=False)
    severity = Column(String(30), nullable=False, index=True)
    description = Column(Text, nullable=True)
    target = Column(Text, nullable=True)
    matched_pattern = Column(Text, nullable=True)
    failed_attempts = Column(Integer, nullable=True)
    failed_requests = Column(Integer, nullable=True)
    unique_usernames = Column(Integer, nullable=True)
    targeted_users = Column(Text, nullable=True)
    event_id = Column(Integer, ForeignKey("security_events.id"), nullable=True)
    incident_id = Column(Integer, ForeignKey("incidents.id"), nullable=True)
    status = Column(String(30), default="NEW", nullable=False)
    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)

    analysis_run = relationship("AnalysisRun", back_populates="alerts")
    event = relationship("SecurityEvent", back_populates="alerts")
    incident = relationship("Incident", back_populates="alerts", foreign_keys=[incident_id])


class Incident(Base):
    __tablename__ = "incidents"

    id = Column(Integer, primary_key=True, index=True)
    analysis_run_id = Column(Integer, ForeignKey("analysis_runs.id"), nullable=True, index=True)
    incident_id = Column(String(50), unique=True, nullable=False, index=True)
    source_ip = Column(String(45), nullable=True, index=True)
    detections = Column(Text, nullable=True)
    related_alerts = Column(Integer, default=0, nullable=False)
    risk_score = Column(Integer, nullable=False)
    severity = Column(String(30), nullable=False, index=True)
    base_risk_score = Column(Integer, nullable=True)
    risk_adjustment = Column(Integer, nullable=True)
    correlation_bonus = Column(Integer, nullable=True, default=0)
    threat_intelligence_reputation = Column(String(50), nullable=True)
    risk_enrichment_reason = Column(Text, nullable=True)
    status = Column(String(30), default="NEW", nullable=False, index=True)
    recommended_action = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utc_now, onupdate=utc_now, nullable=False)

    analysis_run = relationship("AnalysisRun", back_populates="incidents")
    alerts = relationship("Alert", back_populates="incident", foreign_keys="Alert.incident_id")
    notes = relationship("IncidentNote", back_populates="incident", cascade="all, delete-orphan")


class IncidentNote(Base):
    __tablename__ = "incident_notes"

    id = Column(Integer, primary_key=True, index=True)
    incident_id = Column(Integer, ForeignKey("incidents.id"), nullable=False, index=True)
    author_username = Column(String(100), nullable=False)
    note = Column(Text, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)

    incident = relationship("Incident", back_populates="notes")


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(100), nullable=True, index=True)
    action = Column(String(100), nullable=False)
    resource = Column(String(200), nullable=True)
    details = Column(Text, nullable=True)
    success = Column(Boolean, default=True, nullable=False)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)

    user = relationship("User", back_populates="audit_logs")


class ThreatIntelligence(Base):
    __tablename__ = "threat_intelligence"

    id = Column(Integer, primary_key=True, index=True)
    ioc = Column(String(500), nullable=False, index=True)
    ioc_type = Column(String(30), nullable=False, index=True)
    provider = Column(String(100), nullable=False, index=True)
    status = Column(String(50), nullable=False, default="UNKNOWN")
    reputation = Column(String(100), nullable=True)
    reputation_score = Column(Integer, nullable=True)
    country = Column(String(100), nullable=True)
    asn = Column(String(50), nullable=True)
    organization = Column(String(255), nullable=True)
    malicious_count = Column(Integer, nullable=True)
    suspicious_count = Column(Integer, nullable=True)
    harmless_count = Column(Integer, nullable=True)
    undetected_count = Column(Integer, nullable=True)
    raw_response = Column(Text, nullable=True)
    last_checked = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utc_now, onupdate=utc_now, nullable=False)
