# backend/main.py

import asyncio
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Optional

from fastapi import (
    Depends,
    FastAPI,
    File,
    HTTPException,
    UploadFile,
    WebSocket,
    WebSocketDisconnect,
    status,
)
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from sqlalchemy import func
from sqlalchemy.orm import Session

from app.correlator import correlate_alerts
from app.detector import detect_threats
from app.mitre import get_mitre_mapping
from app.parser import parse_apache_file, parse_log_file

from backend.auth import (
    authenticate_user,
    create_access_token,
    get_current_user,
    require_roles,
)
from backend.database import Base, engine, get_db
from backend.threat_intelligence_router import router as threat_intelligence_router
from backend.websocket_manager import manager as websocket_manager
from backend.models import (
    Alert,
    AnalysisRun,
    AuditLog,
    Incident,
    IncidentNote,
    SecurityEvent,
    ThreatIntelligence,
    User,
)

from backend.risk_enrichment import (
    enrich_risk_with_threat_intelligence,
)


# ============================================================
# APPLICATION
# ============================================================

app = FastAPI(
    title="Automated Security Log Analyzer API",
    description=(
        "SOC-oriented security log analysis platform with "
        "PostgreSQL persistence, JWT authentication, "
        "threat detection, alert correlation and analytics."
    ),
    version="2.1.0",
)

# Dedicated Threat Intelligence API.
# Registered before the legacy local-only endpoint below so the
# enhanced router is the authoritative implementation.
app.include_router(threat_intelligence_router)


# ============================================================
# CORS
# ============================================================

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


# ============================================================
# PATHS
# ============================================================

BASE_DIR = Path(__file__).resolve().parent.parent

LOG_DIR = BASE_DIR / "logs"
REPORT_DIR = BASE_DIR / "reports"

AUTH_LOG_PATH = LOG_DIR / "auth.log"
ACCESS_LOG_PATH = LOG_DIR / "access.log"
REPORT_PATH = REPORT_DIR / "security_report.json"

LOG_DIR.mkdir(parents=True, exist_ok=True)
REPORT_DIR.mkdir(parents=True, exist_ok=True)


# ============================================================
# DATABASE INITIALIZATION
# ============================================================

# Tables have already been created with backend.init_db.
# This call is safe and ensures the application can start
# even if a fresh database is used.
Base.metadata.create_all(bind=engine)


# ============================================================
# REQUEST MODELS
# ============================================================

class LoginRequest(BaseModel):
    username: str
    password: str


class IncidentStatusRequest(BaseModel):
    status: str


class IncidentNoteRequest(BaseModel):
    note: str


# ============================================================
# CONSTANTS
# ============================================================

ALLOWED_INCIDENT_STATUSES = {
    "NEW",
    "INVESTIGATING",
    "CONTAINED",
    "RESOLVED",
    "FALSE_POSITIVE",
}

MAX_UPLOAD_SIZE = 10 * 1024 * 1024


# ============================================================
# UTILITY FUNCTIONS
# ============================================================

def utc_now():
    return datetime.now(timezone.utc)


def safe_int(value, default=None):
    try:
        if value is None:
            return default
        return int(value)
    except (TypeError, ValueError):
        return default



def parse_event_timestamp(value):
    """
    Parse ISO, Apache, and Linux syslog timestamps.

    Syslog timestamps do not contain a year. For this lab,
    the current UTC year is used as an explicit fallback.
    The original year cannot be recovered from a yearless
    timestamp alone.
    """
    if not value:
        return None

    if isinstance(value, datetime):   
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)

        return value.astimezone(timezone.utc)

    text = str(value).strip()

    # First try formats that include a year.
    formats_with_year = [
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S",
        "%d/%b/%Y:%H:%M:%S %z",
        "%d/%b/%Y:%H:%M:%S",
    ]

    for fmt in formats_with_year:
        try:
            parsed = datetime.strptime(text, fmt)

            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)

            return parsed

        except ValueError:
            continue

    # Linux syslog format has no year, e.g. Sep 19 09:10:21.
    formats_without_year = [
        "%b %d %H:%M:%S",
        "%b  %d %H:%M:%S",
    ]

    reference_year = datetime.now(timezone.utc).year

    for fmt in formats_without_year:
        try:
            parsed = datetime.strptime(text, fmt)
            parsed = parsed.replace(
                year=reference_year,
                tzinfo=timezone.utc,
            )
            return parsed

        except ValueError:
            continue

    return None



def serialize_targeted_users(value):
    if value is None:
        return None

    if isinstance(value, list):
        return ", ".join(str(item) for item in value)

    if isinstance(value, set):
        return ", ".join(sorted(str(item) for item in value))

    return str(value)


def json_safe(value):
    """
    Convert common Python values into JSON-friendly values.
    """

    if isinstance(value, datetime):
        return value.isoformat()

    if isinstance(value, set):
        return sorted(value)

    if isinstance(value, dict):
        return {
            str(key): json_safe(item)
            for key, item in value.items()
        }

    if isinstance(value, list):
        return [json_safe(item) for item in value]

    return value


# ============================================================
# AUDIT LOGGING
# ============================================================

def write_audit_log(
    db: Session,
    username: Optional[str],
    action: str,
    resource: Optional[str] = None,
    details: Optional[str] = None,
    success: bool = True,
    user_id: Optional[int] = None,
):
    audit = AuditLog(
        username=username,
        action=action,
        resource=resource,
        details=details,
        success=success,
        user_id=user_id,
    )

    db.add(audit)
    db.commit()


# ============================================================
# USER HELPERS
# ============================================================

def get_or_create_database_user(
    db: Session,
    username: str,
):
    """
    The existing auth.py contains the demo application users.

    This function synchronizes those users into PostgreSQL.

    Password verification remains handled by auth.py.
    """

    existing = (
        db.query(User)
        .filter(User.username == username)
        .first()
    )

    if existing:
        return existing

    from backend.auth import USERS

    auth_user = USERS.get(username)

    if not auth_user:
        return None

    # The demo auth implementation currently stores plain demo
    # passwords. The database column is named hashed_password
    # because production migration should use a real hash.
    #
    # For this project migration we store the demo credential
    # only so the PostgreSQL user record exists.
    db_user = User(
        username=auth_user["username"],
        full_name=auth_user["full_name"],
        role=auth_user["role"],
        hashed_password=auth_user["password"],
        is_active=True,
    )

    db.add(db_user)
    db.commit()
    db.refresh(db_user)

    return db_user


# ============================================================
# SECURITY EVENT PERSISTENCE
# ============================================================

def save_security_events(
    db: Session,
    events,
    user_id: Optional[int] = None,
    analysis_run_id: Optional[int] = None,
):
    """
    Persist parsed SSH/Apache events into PostgreSQL.
    """

    saved_events = []

    for event in events:

        security_event = SecurityEvent(
            analysis_run_id=analysis_run_id,
            timestamp=parse_event_timestamp(
                event.get("timestamp")
            ),
            event_type=event.get(
                "event_type",
                "UNKNOWN",
            ),
            source_ip=event.get("source_ip"),
            username=event.get("username"),
            destination_ip=event.get(
                "destination_ip"
            ),
            protocol=event.get("protocol"),
            method=event.get("method"),
            path=event.get("path"),
            status_code=safe_int(
                event.get("status_code")
            ),
            response_size=safe_int(
                event.get("response_size")
            ),
            status=event.get("status"),
            raw_data=str(event),
            created_by=user_id,
        )

        db.add(security_event)
        saved_events.append(security_event)

    db.flush()

    return saved_events


# ============================================================
# ALERT PERSISTENCE
# ============================================================


def save_alerts(
    db: Session,
    alerts,
    event_records=None,
    analysis_run_id: Optional[int] = None,
):
    """
    Persist alerts and link them to a relevant event
    from the same analysis run.
    """

    event_records = list(event_records or [])
    saved_alerts = []

    # Keep only events belonging to this analysis run
    # when the run ID is available.
    if analysis_run_id is not None:
        event_records = [
            event for event in event_records
            if event.analysis_run_id == analysis_run_id
        ]

    def find_linked_event(alert):
        attack_type = alert.get("attack_type", "UNKNOWN")
        source_ip = alert.get("source_ip")

        candidates = [
            event for event in event_records
            if event.source_ip == source_ip
        ]

        if not candidates:
            return None

        # Web alerts must link to HTTP events.
        if attack_type in {
            "SENSITIVE_ENDPOINT_ACCESS",
            "SUSPICIOUS_WEB_REQUEST",
            "HTTP_404_ENUMERATION",
        }:
            candidates = [
                event for event in candidates
                if event.event_type == "HTTP_REQUEST"
            ]

            if attack_type == "HTTP_404_ENUMERATION":
                candidates = [
                    event for event in candidates
                    if event.status_code == 404
                ]

            if not candidates:
                return None

            target = alert.get("target")
            if target:
                exact_path = [
                    event for event in candidates
                    if event.path == target
                ]
                if exact_path:
                    candidates = exact_path

            http_status = alert.get("http_status")
            if http_status is not None:
                exact_status = [
                    event for event in candidates
                    if event.status_code == http_status
                ]
                if exact_status:
                    candidates = exact_status

            # Prefer an event matching the alert's target
            # or status; otherwise use a relevant HTTP event.
            return candidates[0]

        # SSH detections must link to failed SSH logins.
        if attack_type in {
            "SSH_BRUTE_FORCE",
            "PASSWORD_SPRAYING",
        }:
            ssh_candidates = [
                event for event in candidates
                if event.event_type == "SSH_LOGIN_FAILED"
            ]
            return ssh_candidates[0] if ssh_candidates else None

        # For unknown alert types, avoid cross-protocol links.
        return None

    for alert in alerts:
        attack_type = alert.get("attack_type", "UNKNOWN")
        source_ip = alert.get("source_ip")

        linked_event = find_linked_event(alert)
        event_id = linked_event.id if linked_event else None

        targeted_users = serialize_targeted_users(
            alert.get("targeted_users")
        )

        description = build_alert_description(alert)

        db_alert = Alert(
            analysis_run_id=analysis_run_id,
            source_ip=source_ip,
            attack_type=attack_type,
            risk_score=safe_int(alert.get("risk_score"), 0),
            severity=alert.get("severity", "LOW"),
            description=description,
            target=alert.get("target"),
            matched_pattern=alert.get("matched_pattern"),
            failed_attempts=safe_int(alert.get("failed_attempts")),
            failed_requests=safe_int(alert.get("failed_requests")),
            unique_usernames=safe_int(alert.get("unique_usernames")),
            targeted_users=targeted_users,
            event_id=event_id,
            status="NEW",
        )

        db.add(db_alert)
        saved_alerts.append(db_alert)

    db.flush()

    return saved_alerts



def build_alert_description(alert):
    attack_type = alert.get(
        "attack_type",
        "Security Alert",
    )

    if attack_type == "SSH_BRUTE_FORCE":
        attempts = alert.get(
            "failed_attempts",
            0,
        )
        return (
            f"Detected {attempts} failed SSH "
            "authentication attempts from the source IP."
        )

    if attack_type == "PASSWORD_SPRAYING":
        usernames = alert.get(
            "targeted_users",
            [],
        )

        return (
            "Multiple usernames were targeted "
            f"from the source IP: {serialize_targeted_users(usernames)}."
        )

    if attack_type == "SENSITIVE_ENDPOINT_ACCESS":
        return (
            "The source IP accessed a sensitive "
            f"web endpoint: {alert.get('target', 'unknown')}."
        )

    if attack_type == "HTTP_404_ENUMERATION":
        requests = alert.get(
            "failed_requests",
            0,
        )

        return (
            f"Detected repeated HTTP 404 responses "
            f"({requests} requests), indicating possible enumeration."
        )

    if attack_type == "SUSPICIOUS_WEB_REQUEST":
        return (
            "The request matched a suspicious web "
            f"attack pattern: {alert.get('matched_pattern', 'unknown')}."
        )

    return f"Detected security activity: {attack_type}"


# ============================================================
# INCIDENT PERSISTENCE
# ============================================================

def next_incident_number(db: Session):
    latest = (
        db.query(Incident)
        .order_by(Incident.id.desc())
        .first()
    )

    if not latest:
        return 1

    return latest.id + 1



def calculate_correlation_bonus(alerts):
    """Calculate the risk bonus from correlated attack activity."""
    if not alerts:
        return 0

    unique_attack_types = {
        alert.get("attack_type")
        for alert in alerts
        if alert.get("attack_type")
    }

    correlation_bonus = 0

    if len(unique_attack_types) >= 2:
        correlation_bonus += 15

    if len(unique_attack_types) >= 3:
        correlation_bonus += 20

    if len(alerts) >= 5:
        correlation_bonus += 10

    return correlation_bonus


def calculate_incident_risk(alerts):
    if not alerts:
        return 0

    risk_values = [
        max(0, min(100, safe_int(alert.get("risk_score"), 0)))
        for alert in alerts
    ]

    max_risk = max(risk_values)
    correlation_bonus = calculate_correlation_bonus(alerts)

    return min(100, max_risk + correlation_bonus)



def severity_from_risk(score):
    if score >= 80:
        return "CRITICAL"

    if score >= 60:
        return "HIGH"

    if score >= 30:
        return "MEDIUM"

    return "LOW"


def recommended_action_for_incident(
    attack_types,
    severity,
):
    attack_types = set(attack_types)

    if "SUSPICIOUS_WEB_REQUEST" in attack_types:
        return (
            "Investigate the suspicious web request, "
            "review web-server logs, and examine related "
            "activity from the source IP."
        )

    if (
        "SSH_BRUTE_FORCE" in attack_types
        or "PASSWORD_SPRAYING" in attack_types
    ):
        return (
            "Review SSH authentication activity, "
            "targeted accounts, and related authentication events."
        )

    if (
        "HTTP_404_ENUMERATION" in attack_types
        or "SENSITIVE_ENDPOINT_ACCESS" in attack_types
    ):
        return (
            "Review web access logs, targeted endpoints, "
            "and other activity from the source IP."
        )

    if severity == "CRITICAL":
        return (
            "Immediately investigate the correlated activity "
            "and review associated security telemetry."
        )

    return (
        "Review the related alerts and investigate the "
        "source IP and affected resources."
    )



def save_incidents(
    db: Session,
    alerts,
    analysis_run_id: Optional[int] = None,
):
    """
    Group alerts by source IP and persist correlated incidents.
    Apply cached threat intelligence without making external API calls.
    """

    if not alerts:
        return []

    try:
        correlate_alerts(alerts)
    except Exception:
        pass

    grouped = {}

    for alert in alerts:
        source_ip = alert.get("source_ip") or "UNKNOWN"
        grouped.setdefault(source_ip, []).append(alert)

    incidents = []

    for source_ip, source_alerts in grouped.items():
        attack_types = sorted({
            alert.get("attack_type", "UNKNOWN")
            for alert in source_alerts
        })

        correlation_bonus = calculate_correlation_bonus(source_alerts)
        base_risk_score = calculate_incident_risk(source_alerts)

        # Safe defaults are reset for EVERY incident.
        risk_result = {
            "risk_adjustment": 0,
            "risk_score": base_risk_score,
            "threat_intelligence_reputation": "UNKNOWN",
            "risk_enrichment_reason": (
                "Threat intelligence unavailable; base risk preserved."
            ),
        }

        try:
            threat_intel = None

            if source_ip != "UNKNOWN":
                threat_intel = (
                    db.query(ThreatIntelligence)
                    .filter(
                        ThreatIntelligence.ioc == source_ip,
                        ThreatIntelligence.ioc_type == "IP",
                        ThreatIntelligence.provider == "virustotal",
                    )
                    .order_by(
                        ThreatIntelligence.last_checked.desc()
                    )
                    .first()
                )

            threat_intel_data = (
                {
                    "provider": threat_intel.provider,
                    "status": threat_intel.status,
                    "reputation": threat_intel.reputation,
                    "malicious_count": threat_intel.malicious_count,
                    "suspicious_count": threat_intel.suspicious_count,
                }
                if threat_intel
                else None
            )

            risk_result = enrich_risk_with_threat_intelligence(
                base_risk_score,
                threat_intel_data,
            )

        except Exception:
            # Preserve the base score if enrichment fails.
            risk_result = {
                "risk_adjustment": 0,
                "risk_score": base_risk_score,
                "threat_intelligence_reputation": "UNKNOWN",
                "risk_enrichment_reason": (
                    "Threat intelligence lookup failed; "
                    "base risk preserved."
                ),
            }

        risk_score = risk_result["risk_score"]
        severity = severity_from_risk(risk_score)

        incident_number = next_incident_number(db)

        incident = Incident(
            analysis_run_id=analysis_run_id,
            incident_id=f"INC-{incident_number:04d}",
            source_ip=source_ip,
            detections=", ".join(attack_types),
            related_alerts=len(source_alerts),
            risk_score=risk_score,
            severity=severity,
            base_risk_score=base_risk_score,
            risk_adjustment=risk_result["risk_adjustment"],
            correlation_bonus=correlation_bonus,
            threat_intelligence_reputation=(
                risk_result["threat_intelligence_reputation"]
            ),
            risk_enrichment_reason=(
                risk_result["risk_enrichment_reason"]
            ),
            status="NEW",
            recommended_action=recommended_action_for_incident(
                attack_types,
                severity,
            ),
        )

        db.add(incident)
        db.flush()

        for alert in source_alerts:
            db_alert = (
                db.query(Alert)
                .filter(
                    Alert.source_ip == source_ip,
                    Alert.attack_type == alert.get("attack_type"),
                    Alert.incident_id.is_(None),
                    Alert.analysis_run_id == analysis_run_id,
                )
                .order_by(Alert.id.desc())
                .first()
            )

            if db_alert:
                db_alert.incident_id = incident.id

        incidents.append(incident)

    db.flush()

    return incidents



# ============================================================
# SERIALIZATION
# ============================================================

def serialize_user(user):
    return {
        "id": user.id,
        "username": user.username,
        "full_name": user.full_name,
        "role": user.role,
        "is_active": user.is_active,
        "created_at": (
            user.created_at.isoformat()
            if user.created_at
            else None
        ),
    }


def serialize_security_event(event):
    return {
        "id": event.id,
        "timestamp": (
            event.timestamp.isoformat()
            if event.timestamp
            else None
        ),
        "event_type": event.event_type,
        "source_ip": event.source_ip,
        "username": event.username,
        "destination_ip": event.destination_ip,
        "protocol": event.protocol,
        "method": event.method,
        "path": event.path,
        "status_code": event.status_code,
        "response_size": event.response_size,
        "status": event.status,
        "created_at": (
            event.created_at.isoformat()
            if event.created_at
            else None
        ),
    }


def serialize_alert(alert):
    targeted_users = None

    if alert.targeted_users:
        targeted_users = [
            user.strip()
            for user in alert.targeted_users.split(",")
            if user.strip()
        ]

    return {
        "id": alert.id,
        "source_ip": alert.source_ip,
        "attack_type": alert.attack_type,
        "risk_score": alert.risk_score,
        "severity": alert.severity,
        "description": alert.description,
        "target": alert.target,
        "matched_pattern": alert.matched_pattern,
        "failed_attempts": alert.failed_attempts,
        "failed_requests": alert.failed_requests,
        "unique_usernames": alert.unique_usernames,
        "targeted_users": targeted_users,
        "event_id": alert.event_id,
        "incident_id": alert.incident_id,
        "status": alert.status,
        "created_at": (
            alert.created_at.isoformat()
            if alert.created_at
            else None
        ),
    }


def find_incident_by_identifier(db: Session, identifier: str):
    """Find an incident by display ID (INC-0078) or database ID (78)."""
    identifier = str(identifier).strip()

    # Prefer exact public/display ID matches, such as INC-0078.
    incident = (
        db.query(Incident)
        .filter(Incident.incident_id == identifier)
        .first()
    )
    if incident:
        return incident

    # The frontend may send the database primary key, such as 78.
    if identifier.isdigit():
        return (
            db.query(Incident)
            .filter(Incident.id == int(identifier))
            .first()
        )

    return None



def serialize_incident(incident):
    detections = []

    if incident.detections:
        detections = [
            item.strip()
            for item in incident.detections.split(",")
            if item.strip()
        ]

    return {
        "id": incident.id,
        "incident_id": incident.incident_id,
        "source_ip": incident.source_ip,
        "detections": detections,
        "related_alerts": incident.related_alerts,
        "risk_score": incident.risk_score,
        "severity": incident.severity,

        # Risk enrichment fields
        "base_risk_score": incident.base_risk_score,
        "risk_adjustment": incident.risk_adjustment,
        "correlation_bonus": incident.correlation_bonus,
        "threat_intelligence_reputation": (
            incident.threat_intelligence_reputation
        ),
        "risk_enrichment_reason": incident.risk_enrichment_reason,

        "status": incident.status,
        "recommended_action": incident.recommended_action,
        "created_at": (
            incident.created_at.isoformat()
            if incident.created_at
            else None
        ),
        "updated_at": (
            incident.updated_at.isoformat()
            if incident.updated_at
            else None
        ),
    }



def serialize_note(note):
    return {
        "id": note.id,
        "incident_id": note.incident_id,
        "author_username": note.author_username,
        "note": note.note,
        "created_at": (
            note.created_at.isoformat()
            if note.created_at
            else None
        ),
    }


# ============================================================
# AUTHENTICATION
# ============================================================

@app.post("/api/auth/login")
def login(
    payload: LoginRequest,
    db: Session = Depends(get_db),
):
    user_data = authenticate_user(
        payload.username,
        payload.password,
    )

    if not user_data:
        write_audit_log(
            db=db,
            username=payload.username,
            action="LOGIN",
            resource="/api/auth/login",
            details="Authentication failed",
            success=False,
        )

        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
        )

    db_user = get_or_create_database_user(
        db,
        payload.username,
    )

    if not db_user:
        raise HTTPException(
            status_code=500,
            detail="Unable to synchronize user with database",
        )

    if not db_user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is inactive",
        )

    token = create_access_token(
        user_data["username"],
        user_data["role"],
    )

    write_audit_log(
        db=db,
        username=user_data["username"],
        action="LOGIN",
        resource="/api/auth/login",
        details="Authentication successful",
        success=True,
        user_id=db_user.id,
    )

    return {
        "access_token": token,
        "token_type": "bearer",
        "user": serialize_user(db_user),
    }


@app.get("/api/auth/me")
def current_user(
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    db_user = (
        db.query(User)
        .filter(
            User.username
            == current_user["username"]
        )
        .first()
    )

    if not db_user:
        db_user = get_or_create_database_user(
            db,
            current_user["username"],
        )

    if not db_user:
        raise HTTPException(
            status_code=404,
            detail="User not found",
        )

    return {
        "user": serialize_user(db_user)
    }


# ============================================================
# REAL-TIME SOC MONITORING
# ============================================================

@app.on_event("startup")
async def initialize_websocket_manager():
    """Store the running event loop for background broadcasts."""
    websocket_manager.set_event_loop(asyncio.get_running_loop())


@app.websocket("/ws/live")
async def live_websocket(websocket: WebSocket):
    """Real-time SOC dashboard WebSocket endpoint."""
    # Accept the handshake BEFORE registering the connection.
    # This avoids a 403 handshake rejection and keeps the browser
    # WebSocket connection independent from REST JWT headers.
    await websocket.accept()
    websocket_manager.active_connections.append(websocket)

    try:
        await websocket.send_json({
            "type": "connection",
            "status": "connected",
            "message": "SOC live monitoring connection established",
            "connected_clients": websocket_manager.client_count,
            "timestamp": utc_now().isoformat(),
        })

        while True:
            message = await websocket.receive_json()
            message_type = message.get("type", "ping")

            if message_type == "ping":
                await websocket.send_json({
                    "type": "pong",
                    "timestamp": utc_now().isoformat(),
                })

            elif message_type == "status":
                await websocket.send_json({
                    "type": "connection_status",
                    "status": "connected",
                    "connected_clients": websocket_manager.client_count,
                    "timestamp": utc_now().isoformat(),
                })

            else:
                await websocket.send_json({
                    "type": "ack",
                    "message": "Message received",
                    "timestamp": utc_now().isoformat(),
                })

    except WebSocketDisconnect:
        pass
    except Exception as exc:
        print(f"[WebSocket] Client error: {exc}")
    finally:
        websocket_manager.disconnect(websocket)



# ============================================================
# ROOT / HEALTH
# ============================================================

@app.get("/")
def root():
    return {
        "message": "Security Log Analyzer API",
        "version": "2.0.0",
        "database": "PostgreSQL",
        "status": "online",
        "docs": "/docs",
    }


@app.get("/api/health")
def health():
    return {
        "status": "healthy",
        "service": "security-log-analyzer",
        "database": "postgresql",
    }


# ============================================================
# SUMMARY
# ============================================================

@app.get("/api/summary")
def get_summary(
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    total_events = (
        db.query(
            func.count(SecurityEvent.id)
        ).scalar()
        or 0
    )

    total_alerts = (
        db.query(
            func.count(Alert.id)
        ).scalar()
        or 0
    )

    total_incidents = (
        db.query(
            func.count(Incident.id)
        ).scalar()
        or 0
    )

    critical_alerts = (
        db.query(
            func.count(Alert.id)
        )
        .filter(
            Alert.severity == "CRITICAL"
        )
        .scalar()
        or 0
    )

    high_alerts = (
        db.query(
            func.count(Alert.id)
        )
        .filter(
            Alert.severity == "HIGH"
        )
        .scalar()
        or 0
    )

    medium_alerts = (
        db.query(
            func.count(Alert.id)
        )
        .filter(
            Alert.severity == "MEDIUM"
        )
        .scalar()
        or 0
    )

    low_alerts = (
        db.query(
            func.count(Alert.id)
        )
        .filter(
            Alert.severity == "LOW"
        )
        .scalar()
        or 0
    )

    critical_incidents = (
        db.query(
            func.count(Incident.id)
        )
        .filter(
            Incident.severity == "CRITICAL"
        )
        .scalar()
        or 0
    )

    return {
        "total_events": total_events,
        "total_alerts": total_alerts,
        "total_incidents": total_incidents,
        "critical_alerts": critical_alerts,
        "high_alerts": high_alerts,
        "medium_alerts": medium_alerts,
        "low_alerts": low_alerts,
        "critical_incidents": critical_incidents,
        "database": "PostgreSQL",
    }


# ============================================================
# ALERTS
# ============================================================

@app.get("/api/alerts")
def get_alerts(
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    alerts = (
        db.query(Alert)
        .order_by(
            Alert.created_at.desc()
        )
        .all()
    )

    return {
        "alerts": [
            serialize_alert(alert)
            for alert in alerts
        ],
        "count": len(alerts),
    }


@app.get("/api/alerts/enriched")
def get_enriched_alerts(
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    alerts = (
        db.query(Alert)
        .order_by(
            Alert.created_at.desc()
        )
        .all()
    )

    result = []

    for alert in alerts:

        item = serialize_alert(alert)

        mitre = get_mitre_mapping(
            alert.attack_type
        )

        item["mitre"] = mitre

        if alert.event_id:
            event = (
                db.query(SecurityEvent)
                .filter(
                    SecurityEvent.id
                    == alert.event_id
                )
                .first()
            )

            if event:
                item["event"] = (
                    serialize_security_event(
                        event
                    )
                )

        result.append(item)

    return {
        "alerts": result,
        "count": len(result),
    }


# ============================================================
# INCIDENTS
# ============================================================

@app.get("/api/incidents")
def get_incidents(
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    incidents = (
        db.query(Incident)
        .order_by(
            Incident.created_at.desc()
        )
        .all()
    )

    return {
        "incidents": [
            serialize_incident(incident)
            for incident in incidents
        ],
        "count": len(incidents),
    }


@app.get("/api/incidents/{incident_id}")
def get_incident(
    incident_id: str,
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    incident = find_incident_by_identifier(db, incident_id)

    if not incident:
        raise HTTPException(
            status_code=404,
            detail="Incident not found",
        )

    alerts = (
        db.query(Alert)
        .filter(
            Alert.incident_id
            == incident.id
        )
        .order_by(
            Alert.created_at.desc()
        )
        .all()
    )

    notes = (
        db.query(IncidentNote)
        .filter(
            IncidentNote.incident_id
            == incident.id
        )
        .order_by(
            IncidentNote.created_at.desc()
        )
        .all()
    )

    return {
        "incident": serialize_incident(
            incident
        ),
        "alerts": [
            serialize_alert(alert)
            for alert in alerts
        ],
        "notes": [
            serialize_note(note)
            for note in notes
        ],
    }


# ============================================================
# INCIDENT STATUS
# ============================================================

@app.post("/api/incidents/{incident_id}/status")
def update_incident_status(
    incident_id: str,
    payload: IncidentStatusRequest,
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    new_status = payload.status.upper().strip()

    if new_status not in ALLOWED_INCIDENT_STATUSES:
        raise HTTPException(
            status_code=400,
            detail=(
                "Invalid incident status. "
                f"Allowed values: "
                f"{', '.join(sorted(ALLOWED_INCIDENT_STATUSES))}"
            ),
        )

    incident = find_incident_by_identifier(db, incident_id)

    if not incident:
        raise HTTPException(
            status_code=404,
            detail="Incident not found",
        )

    old_status = incident.status

    incident.status = new_status
    incident.updated_at = utc_now()

    db.commit()
    db.refresh(incident)

    db_user = (
        db.query(User)
        .filter(
            User.username
            == current_user["username"]
        )
        .first()
    )

    write_audit_log(
        db=db,
        username=current_user["username"],
        action="UPDATE_INCIDENT_STATUS",
        resource=incident_id,
        details=(
            f"Status changed from "
            f"{old_status} to {new_status}"
        ),
        success=True,
        user_id=(
            db_user.id
            if db_user
            else None
        ),
    )

    return {
        "message": "Incident status updated",
        "incident": serialize_incident(
            incident
        ),
    }


# ============================================================
# INCIDENT NOTES
# ============================================================

@app.post("/api/incidents/{incident_id}/notes")
def add_incident_note(
    incident_id: str,
    payload: IncidentNoteRequest,
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    note_text = payload.note.strip()

    if not note_text:
        raise HTTPException(
            status_code=400,
            detail="Note cannot be empty",
        )

    if len(note_text) > 5000:
        raise HTTPException(
            status_code=400,
            detail="Note cannot exceed 5000 characters",
        )

    incident = find_incident_by_identifier(db, incident_id)

    if not incident:
        raise HTTPException(
            status_code=404,
            detail="Incident not found",
        )

    note = IncidentNote(
        incident_id=incident.id,
        author_username=current_user["username"],
        note=note_text,
    )

    db.add(note)
    db.commit()
    db.refresh(note)

    db_user = (
        db.query(User)
        .filter(
            User.username
            == current_user["username"]
        )
        .first()
    )

    write_audit_log(
        db=db,
        username=current_user["username"],
        action="ADD_INCIDENT_NOTE",
        resource=incident_id,
        details="Incident investigation note added",
        success=True,
        user_id=(
            db_user.id
            if db_user
            else None
        ),
    )

    return {
        "message": "Incident note added",
        "note": serialize_note(note),
    }


# ============================================================
# ANALYTICS
# ============================================================

@app.get("/api/analytics")
def get_analytics(
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    severity_rows = (
        db.query(
            Alert.severity,
            func.count(Alert.id),
        )
        .group_by(Alert.severity)
        .all()
    )

    attack_rows = (
        db.query(
            Alert.attack_type,
            func.count(Alert.id),
        )
        .group_by(Alert.attack_type)
        .order_by(
            func.count(Alert.id).desc()
        )
        .all()
    )

    source_rows = (
        db.query(
            Alert.source_ip,
            func.count(Alert.id),
        )
        .filter(
            Alert.source_ip.isnot(None)
        )
        .group_by(Alert.source_ip)
        .order_by(
            func.count(Alert.id).desc()
        )
        .limit(10)
        .all()
    )

    incident_status_rows = (
        db.query(
            Incident.status,
            func.count(Incident.id),
        )
        .group_by(Incident.status)
        .all()
    )

    severity_distribution = {
        "CRITICAL": 0,
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0,
    }

    for severity, count in severity_rows:
        severity_distribution[
            severity
        ] = count

    attack_distribution = [
        {
            "attack_type": attack_type,
            "count": count,
        }
        for attack_type, count in attack_rows
    ]

    top_source_ips = [
        {
            "source_ip": source_ip,
            "count": count,
        }
        for source_ip, count in source_rows
    ]

    incident_status_distribution = {
        status_name: count
        for status_name, count
        in incident_status_rows
    }

    total_risk = (
        db.query(
            func.sum(Alert.risk_score)
        ).scalar()
        or 0
    )

    average_risk = (
        db.query(
            func.avg(Alert.risk_score)
        ).scalar()
        or 0
    )

    return {
        "severity_distribution": (
            severity_distribution
        ),
        "attack_distribution": (
            attack_distribution
        ),
        "top_source_ips": top_source_ips,
        "incident_status_distribution": (
            incident_status_distribution
        ),
        "total_risk": int(total_risk),
        "average_risk": round(
            float(average_risk),
            2,
        ),
        "database": "PostgreSQL",
    }


# ============================================================
# THREAT INTELLIGENCE
# ============================================================

@app.get("/api/threat-intelligence/{ip}")
def get_threat_intelligence(
    ip: str,
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    alert_count = (
        db.query(
            func.count(Alert.id)
        )
        .filter(
            Alert.source_ip == ip
        )
        .scalar()
        or 0
    )

    event_count = (
        db.query(
            func.count(SecurityEvent.id)
        )
        .filter(
            SecurityEvent.source_ip == ip
        )
        .scalar()
        or 0
    )

    incident_count = (
        db.query(
            func.count(Incident.id)
        )
        .filter(
            Incident.source_ip == ip
        )
        .scalar()
        or 0
    )

    attack_types = (
        db.query(
            Alert.attack_type
        )
        .filter(
            Alert.source_ip == ip
        )
        .distinct()
        .all()
    )

    return {
        "ip": ip,
        "source": "Local Security Log Analyzer",
        "reputation_available": False,
        "reputation": (
            "Observed in local detection engine"
            if alert_count > 0
            else "No local observation"
        ),
        "alert_count": alert_count,
        "event_count": event_count,
        "incident_count": incident_count,
        "attack_types": [
            item[0]
            for item in attack_types
        ],
        "note": (
            "This endpoint reports local telemetry "
            "only. It does not claim external IP reputation."
        ),
    }


# ============================================================
# ANALYSIS ENGINE
# ============================================================

def create_analysis_run(db: Session, username: Optional[str] = None):
    latest = (
        db.query(AnalysisRun)
        .order_by(AnalysisRun.id.desc())
        .first()
    )

    next_number = (latest.id + 1) if latest else 1

    analysis_run = AnalysisRun(
        run_id=f"RUN-{next_number:06d}",
        status="RUNNING",
        triggered_by=username,
        events_count=0,
        alerts_count=0,
        incidents_count=0,
        started_at=utc_now(),
    )

    db.add(analysis_run)
    db.commit()
    db.refresh(analysis_run)
    return analysis_run


def serialize_analysis_run(run):
    return {
        "id": run.id,
        "run_id": run.run_id,
        "status": run.status,
        "events_count": run.events_count,
        "alerts_count": run.alerts_count,
        "incidents_count": run.incidents_count,
        "triggered_by": run.triggered_by,
        "started_at": (
            run.started_at.isoformat()
            if run.started_at
            else None
        ),
        "completed_at": (
            run.completed_at.isoformat()
            if run.completed_at
            else None
        ),
        "error_message": run.error_message,
    }


def run_analysis(
    db: Session,
    auth_path: Path,
    access_path: Path,
    user_id: Optional[int] = None,
    username: Optional[str] = None,
):
    analysis_run = create_analysis_run(
        db,
        username=username,
    )

    websocket_manager.broadcast_sync({
        "type": "analysis_run_started",
        "timestamp": utc_now().isoformat(),
        "data": {
            "run_id": analysis_run.run_id,
            "status": analysis_run.status,
            "triggered_by": username,
        },
    })

    transaction_committed = False
    try:
        events = []

        if auth_path.exists():
            ssh_events = parse_log_file(
                str(auth_path)
            )
            events.extend(ssh_events)

        if access_path.exists():
            web_events = parse_apache_file(
                str(access_path)
            )
            events.extend(web_events)

        alerts = detect_threats(events) if events else []

        db_events = save_security_events(
            db,
            events,
            user_id=user_id,
            analysis_run_id=analysis_run.id,
        )

        for event in db_events:
            websocket_manager.broadcast_sync({
                "type": "security_event",
                "timestamp": utc_now().isoformat(),
                "data": serialize_security_event(event),
            })

        db_alerts = save_alerts(
            db,
            alerts,
            event_records=db_events,
            analysis_run_id=analysis_run.id,
        )

        for alert in db_alerts:
            websocket_manager.broadcast_sync({
                "type": "security_alert",
                "timestamp": utc_now().isoformat(),
                "data": serialize_alert(alert),
            })

        db_incidents = save_incidents(
            db,
            alerts,
            analysis_run_id=analysis_run.id,
        )

        for incident in db_incidents:
            websocket_manager.broadcast_sync({
                "type": "security_incident",
                "timestamp": utc_now().isoformat(),
                "data": serialize_incident(incident),
            })

        analysis_run.events_count = len(db_events)
        analysis_run.alerts_count = len(db_alerts)
        analysis_run.incidents_count = len(db_incidents)
        analysis_run.status = "COMPLETED"
        analysis_run.completed_at = utc_now()
        analysis_run.error_message = None

        db.commit()
        transaction_committed = True
        db.refresh(analysis_run)

        websocket_manager.broadcast_sync({
            "type": "analysis_run_completed",
            "timestamp": utc_now().isoformat(),
            "data": {
                "run": serialize_analysis_run(analysis_run),
                "summary": {
                    "events": len(db_events),
                    "alerts": len(db_alerts),
                    "incidents": len(db_incidents),
                },
            },
        })

        return {
            "run": serialize_analysis_run(analysis_run),
            "events": [
                serialize_security_event(event)
                for event in db_events
            ],
            "alerts": [
                serialize_alert(alert)
                for alert in db_alerts
            ],
            "incidents": [
                serialize_incident(incident)
                for incident in db_incidents
            ],
        }

    except Exception as exc:
        if transaction_committed:
            raise

        db.rollback()

        failed_run = (
            db.query(AnalysisRun)
            .filter(AnalysisRun.id == analysis_run.id)
            .first()
        )

        if failed_run:
            failed_run.status = "FAILED"
            failed_run.completed_at = utc_now()
            failed_run.error_message = str(exc)[:4000]
            db.commit()

            websocket_manager.broadcast_sync({
                "type": "analysis_run_failed",
                "timestamp": utc_now().isoformat(),
                "data": {
                    "run": serialize_analysis_run(failed_run),
                    "error": failed_run.error_message,
                },
            })

        raise


# ============================================================
# ANALYSIS RUNS
# ============================================================

@app.get("/api/analysis/runs")
def get_analysis_runs(
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    runs = (
        db.query(AnalysisRun)
        .order_by(AnalysisRun.id.desc())
        .all()
    )

    return {
        "runs": [
            serialize_analysis_run(run)
            for run in runs
        ],
        "count": len(runs),
    }


@app.get("/api/analysis/runs/latest")
def get_latest_analysis_run(
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    run = (
        db.query(AnalysisRun)
        .order_by(AnalysisRun.id.desc())
        .first()
    )

    if not run:
        raise HTTPException(
            status_code=404,
            detail="No analysis runs found",
        )

    return {
        "run": serialize_analysis_run(run),
    }


@app.get("/api/analysis/runs/{run_id}")
def get_analysis_run(
    run_id: str,
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    run = (
        db.query(AnalysisRun)
        .filter(AnalysisRun.run_id == run_id)
        .first()
    )

    if not run:
        raise HTTPException(
            status_code=404,
            detail="Analysis run not found",
        )

    events = (
        db.query(SecurityEvent)
        .filter(SecurityEvent.analysis_run_id == run.id)
        .order_by(SecurityEvent.id.asc())
        .all()
    )

    alerts = (
        db.query(Alert)
        .filter(Alert.analysis_run_id == run.id)
        .order_by(Alert.id.desc())
        .all()
    )

    incidents = (
        db.query(Incident)
        .filter(Incident.analysis_run_id == run.id)
        .order_by(Incident.id.desc())
        .all()
    )

    return {
        "run": serialize_analysis_run(run),
        "events": [serialize_security_event(item) for item in events],
        "alerts": [serialize_alert(item) for item in alerts],
        "incidents": [serialize_incident(item) for item in incidents],
    }


# ============================================================
# RUN EXISTING LOGS
# ============================================================

@app.post("/api/analyze/run")
def analyze_existing_logs(
    current_user=Depends(
        require_roles(
            "SOC_ADMIN",
            "SOC_ANALYST",
        )
    ),
    db: Session = Depends(get_db),
):
    db_user = (
        db.query(User)
        .filter(
            User.username
            == current_user["username"]
        )
        .first()
    )

    result = run_analysis(
        db=db,
        auth_path=AUTH_LOG_PATH,
        access_path=ACCESS_LOG_PATH,
        user_id=(
            db_user.id
            if db_user
            else None
        ),
        username=current_user["username"],
    )

    write_audit_log(
        db=db,
        username=current_user["username"],
        action="RUN_LOG_ANALYSIS",
        resource="/api/analyze/run",
        details=(
            f"Analyzed {len(result['events'])} events, "
            f"generated {len(result['alerts'])} alerts "
            f"and {len(result['incidents'])} incidents."
        ),
        success=True,
        user_id=(
            db_user.id
            if db_user
            else None
        ),
    )

    return {
        "message": "Log analysis completed",
        "database": "PostgreSQL",
        "events": result["events"],
        "alerts": result["alerts"],
        "incidents": result["incidents"],
        "summary": {
            "events": len(result["events"]),
            "alerts": len(result["alerts"]),
            "incidents": len(result["incidents"]),
        },
    }


# ============================================================
# UPLOAD LOGS
# ============================================================

async def save_upload(
    upload: UploadFile,
):
    if not upload:
        return None

    content = await upload.read()

    if len(content) > MAX_UPLOAD_SIZE:
        raise HTTPException(
            status_code=413,
            detail=(
                f"Uploaded file exceeds the "
                f"{MAX_UPLOAD_SIZE // (1024 * 1024)} MB limit."
            ),
        )

    suffix = Path(
        upload.filename or ""
    ).suffix or ".log"

    temp_file = NamedTemporaryFile(
        delete=False,
        suffix=suffix,
    )

    temp_path = Path(
        temp_file.name
    )

    try:
        temp_file.write(content)
    finally:
        temp_file.close()

    return temp_path


@app.post("/api/analyze/upload")
async def analyze_uploaded_logs(
    auth_file: Optional[UploadFile] = File(
        default=None
    ),
    access_file: Optional[UploadFile] = File(
        default=None
    ),
    current_user=Depends(
        require_roles(
            "SOC_ADMIN",
            "SOC_ANALYST",
        )
    ),
    db: Session = Depends(get_db),
):
    if not auth_file and not access_file:
        raise HTTPException(
            status_code=400,
            detail=(
                "Upload at least one SSH auth "
                "log or Apache access log."
            ),
        )

    auth_temp = None
    access_temp = None

    try:
        if auth_file:
            auth_temp = await save_upload(
                auth_file
            )

        if access_file:
            access_temp = await save_upload(
                access_file
            )

        db_user = (
            db.query(User)
            .filter(
                User.username
                == current_user["username"]
            )
            .first()
        )

        result = run_analysis(
            db=db,
            auth_path=(
                auth_temp
                if auth_temp
                else Path("__missing_auth.log")
            ),
            access_path=(
                access_temp
                if access_temp
                else Path("__missing_access.log")
            ),
            user_id=(
                db_user.id
                if db_user
                else None
            ),
            username=current_user["username"],
        )

        write_audit_log(
            db=db,
            username=current_user["username"],
            action="UPLOAD_LOG_ANALYSIS",
            resource="/api/analyze/upload",
            details=(
                f"Uploaded and analyzed "
                f"{len(result['events'])} events."
            ),
            success=True,
            user_id=(
                db_user.id
                if db_user
                else None
            ),
        )

        return {
            "message": (
                "Uploaded log analysis completed"
            ),
            "database": "PostgreSQL",
            "events": result["events"],
            "alerts": result["alerts"],
            "incidents": result["incidents"],
            "summary": {
                "events": len(
                    result["events"]
                ),
                "alerts": len(
                    result["alerts"]
                ),
                "incidents": len(
                    result["incidents"]
                ),
            },
        }

    finally:
        if auth_temp:
            try:
                auth_temp.unlink(
                    missing_ok=True
                )
            except Exception:
                pass

        if access_temp:
            try:
                access_temp.unlink(
                    missing_ok=True
                )
            except Exception:
                pass


# ============================================================
# DATABASE INFORMATION
# ============================================================

@app.get("/api/database/status")
def database_status(
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    try:
        users = (
            db.query(
                func.count(User.id)
            ).scalar()
            or 0
        )

        events = (
            db.query(
                func.count(SecurityEvent.id)
            ).scalar()
            or 0
        )

        alerts = (
            db.query(
                func.count(Alert.id)
            ).scalar()
            or 0
        )

        incidents = (
            db.query(
                func.count(Incident.id)
            ).scalar()
            or 0
        )

        analysis_runs = (
            db.query(
                func.count(AnalysisRun.id)
            ).scalar()
            or 0
        )

        return {
            "status": "connected",
            "database": "PostgreSQL",
            "tables": {
                "users": users,
                "security_events": events,
                "alerts": alerts,
                "incidents": incidents,
                "analysis_runs": analysis_runs,
            },
        }

    except Exception as exc:
        raise HTTPException(
            status_code=500,
            detail=(
                "Database query failed: "
                f"{str(exc)}"
            ),
        )


# ============================================================
# DEVELOPMENT INFORMATION
# ============================================================

@app.get("/api/system/info")
def system_info(
    current_user=Depends(
        require_roles("SOC_ADMIN")
    ),
):
    return {
        "application": (
            "Automated Security Log Analyzer"
        ),
        "version": "2.0.0",
        "backend": "FastAPI",
        "database": "PostgreSQL",
        "authentication": "JWT",
        "authorization": "RBAC",
        "log_sources": [
            "SSH",
            "Apache",
        ],
        "detection_engine": [
            "SSH_BRUTE_FORCE",
            "PASSWORD_SPRAYING",
            "SENSITIVE_ENDPOINT_ACCESS",
            "HTTP_404_ENUMERATION",
            "SUSPICIOUS_WEB_REQUEST",
        ],
    }