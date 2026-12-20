"""
Threat Intelligence Service

Provider-independent threat intelligence layer.

Providers:
- local
- virustotal

Features:
- IPv4 validation
- private/public IP detection
- VirusTotal IP reputation lookup
- PostgreSQL persistence
- cache support
- normalized threat-intelligence response
- safe server-side API key handling
- VirusTotal error handling
"""

from __future__ import annotations

import ipaddress
import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx
from dotenv import load_dotenv
from sqlalchemy.orm import Session

from backend.models import ThreatIntelligence


# ============================================================
# ENVIRONMENT
# ============================================================

# Project root:
# security-log-analyzer/
# ├── .env
# ├── backend/
# │   └── threat_intelligence.py
#
PROJECT_ROOT = Path(__file__).resolve().parents[1]

ENV_FILE = PROJECT_ROOT / ".env"

# Load project-level .env explicitly.
load_dotenv(ENV_FILE)


# ============================================================
# CONFIGURATION
# ============================================================

DEFAULT_PROVIDER = "local"
DEFAULT_CACHE_HOURS = 24

VIRUSTOTAL_API_URL = "https://www.virustotal.com/api/v3/ip_addresses"

DEFAULT_TIMEOUT_SECONDS = 15


# ============================================================
# PROVIDER CONFIGURATION
# ============================================================

def get_provider_name() -> str:
    """
    Return the configured threat-intelligence provider.

    Example .env:

        THREAT_INTEL_PROVIDER=virustotal
    """

    return os.getenv(
        "THREAT_INTEL_PROVIDER",
        DEFAULT_PROVIDER,
    ).strip().lower()


def get_cache_hours() -> int:
    """
    Return cache duration in hours.
    """

    raw_value = os.getenv(
        "THREAT_INTEL_CACHE_HOURS",
        str(DEFAULT_CACHE_HOURS),
    )

    try:
        value = int(raw_value)

        if value <= 0:
            return DEFAULT_CACHE_HOURS

        return value

    except (TypeError, ValueError):
        return DEFAULT_CACHE_HOURS


def get_virustotal_api_key() -> str | None:
    """
    Read VirusTotal API key from environment.

    The key is intentionally never returned in API responses
    and never included in log output.
    """

    value = os.getenv("VIRUSTOTAL_API_KEY")

    if not value:
        return None

    value = value.strip()

    if not value:
        return None

    return value


# ============================================================
# IP VALIDATION
# ============================================================

def normalize_ipv4(value: Any) -> str | None:
    """
    Validate and normalize an IPv4 address.
    """

    if value is None:
        return None

    value = str(value).strip()

    if not value:
        return None

    try:
        address = ipaddress.ip_address(value)

        if address.version != 4:
            return None

        return str(address)

    except ValueError:
        return None


def is_private_ipv4(value: Any) -> bool:
    """
    Return True when an IPv4 address belongs to a private/reserved
    address space that should not be sent to an external provider.
    """

    normalized = normalize_ipv4(value)

    if normalized is None:
        return False

    try:
        address = ipaddress.ip_address(normalized)

        return (
            address.is_private
            or address.is_loopback
            or address.is_link_local
            or address.is_reserved
            or address.is_unspecified
        )

    except ValueError:
        return False


# ============================================================
# EMPTY / NORMALIZED RESULTS
# ============================================================

def empty_result(
    ip: str,
    provider: str,
    status: str = "UNKNOWN",
) -> dict[str, Any]:
    """
    Create a normalized empty threat-intelligence response.
    """

    return {
        "ioc": ip,
        "ioc_type": "IP",
        "provider": provider,
        "status": status,
        "reputation": "UNKNOWN",
        "reputation_score": 0,
        "country": None,
        "asn": None,
        "organization": None,
        "malicious_count": 0,
        "suspicious_count": 0,
        "harmless_count": 0,
        "undetected_count": 0,
        "raw_response": None,
    }


# ============================================================
# LOCAL PROVIDER
# ============================================================

def local_provider_lookup(ip: str) -> dict[str, Any]:
    """
    Local provider.

    No external network request is performed.
    """

    if is_private_ipv4(ip):

        return {
            "ioc": ip,
            "ioc_type": "IP",
            "provider": "local",
            "status": "INTERNAL",
            "reputation": "UNKNOWN",
            "reputation_score": 0,
            "country": None,
            "asn": None,
            "organization": "Private/Internal Network",
            "malicious_count": 0,
            "suspicious_count": 0,
            "harmless_count": 0,
            "undetected_count": 0,
            "raw_response": None,
        }

    return {
        "ioc": ip,
        "ioc_type": "IP",
        "provider": "local",
        "status": "NOT_CHECKED",
        "reputation": "UNKNOWN",
        "reputation_score": 0,
        "country": None,
        "asn": None,
        "organization": None,
        "malicious_count": 0,
        "suspicious_count": 0,
        "harmless_count": 0,
        "undetected_count": 0,
        "raw_response": None,
    }


# ============================================================
# VIRUSTOTAL
# ============================================================

def virustotal_provider_lookup(ip: str) -> dict[str, Any]:
    """
    Query VirusTotal for an IPv4 address.

    API key is kept server-side and is never returned.
    """

    # --------------------------------------------------------
    # Never send private/reserved IPs to VirusTotal
    # --------------------------------------------------------

    if is_private_ipv4(ip):

        result = empty_result(
            ip,
            "virustotal",
            "INTERNAL",
        )

        result["organization"] = "Private/Internal Network"

        return result

    # --------------------------------------------------------
    # API key
    # --------------------------------------------------------

    api_key = get_virustotal_api_key()

    if not api_key:

        return empty_result(
            ip,
            "virustotal",
            "NOT_CONFIGURED",
        )

    # --------------------------------------------------------
    # API request
    # --------------------------------------------------------

    url = f"{VIRUSTOTAL_API_URL}/{ip}"

    headers = {
        "x-apikey": api_key,
        "Accept": "application/json",
    }

    try:

        with httpx.Client(
            timeout=DEFAULT_TIMEOUT_SECONDS,
            follow_redirects=True,
        ) as client:

            response = client.get(
                url,
                headers=headers,
            )

    except httpx.TimeoutException:

        return empty_result(
            ip,
            "virustotal",
            "PROVIDER_TIMEOUT",
        )

    except httpx.RequestError:

        return empty_result(
            ip,
            "virustotal",
            "PROVIDER_ERROR",
        )

    # --------------------------------------------------------
    # HTTP status handling
    # --------------------------------------------------------

    if response.status_code == 401:

        return empty_result(
            ip,
            "virustotal",
            "AUTH_FAILED",
        )

    if response.status_code == 403:

        return empty_result(
            ip,
            "virustotal",
            "API_FORBIDDEN",
        )

    if response.status_code == 404:

        return empty_result(
            ip,
            "virustotal",
            "NOT_FOUND",
        )

    if response.status_code == 429:

        return empty_result(
            ip,
            "virustotal",
            "RATE_LIMITED",
        )

    if response.status_code >= 400:

        return empty_result(
            ip,
            "virustotal",
            "PROVIDER_ERROR",
        )

    # --------------------------------------------------------
    # Parse JSON
    # --------------------------------------------------------

    try:

        payload = response.json()

    except ValueError:

        return empty_result(
            ip,
            "virustotal",
            "INVALID_RESPONSE",
        )

    # --------------------------------------------------------
    # VirusTotal response structure
    # --------------------------------------------------------

    data = payload.get("data") or {}

    attributes = data.get("attributes") or {}

    analysis_stats = (
        attributes.get("last_analysis_stats")
        or {}
    )

    malicious_count = int(
        analysis_stats.get("malicious", 0) or 0
    )

    suspicious_count = int(
        analysis_stats.get("suspicious", 0) or 0
    )

    harmless_count = int(
        analysis_stats.get("harmless", 0) or 0
    )

    undetected_count = int(
        analysis_stats.get("undetected", 0) or 0
    )

    # --------------------------------------------------------
    # Determine normalized status
    # --------------------------------------------------------

    if malicious_count > 0:

        status = "MALICIOUS"

    elif suspicious_count > 0:

        status = "SUSPICIOUS"

    else:

        status = "NO_DETECTIONS"

    # --------------------------------------------------------
    # Reputation
    # --------------------------------------------------------

    reputation_score = attributes.get(
        "reputation",
        0,
    )

    try:
        reputation_score = int(
            reputation_score or 0
        )

    except (TypeError, ValueError):

        reputation_score = 0

    if malicious_count > 0:

        reputation = "MALICIOUS"

    elif suspicious_count > 0:

        reputation = "SUSPICIOUS"

    elif harmless_count > 0:

        reputation = "CLEAN"

    else:

        reputation = "UNKNOWN"

    # --------------------------------------------------------
    # Metadata
    # --------------------------------------------------------

    country = attributes.get("country")

    asn = attributes.get("asn")

    organization = attributes.get("as_owner")

    # Normalize ASN to string
    if asn is not None:

        asn = str(asn)

    # --------------------------------------------------------
    # Raw response
    #
    # Store JSON for audit/debugging.
    # API key is NOT part of this payload.
    # --------------------------------------------------------

    try:

        raw_response = json.dumps(
            payload,
            ensure_ascii=False,
        )

    except (TypeError, ValueError):

        raw_response = None

    # --------------------------------------------------------
    # Final normalized result
    # --------------------------------------------------------

    return {
        "ioc": ip,
        "ioc_type": "IP",
        "provider": "virustotal",
        "status": status,
        "reputation": reputation,
        "reputation_score": reputation_score,
        "country": country,
        "asn": asn,
        "organization": organization,
        "malicious_count": malicious_count,
        "suspicious_count": suspicious_count,
        "harmless_count": harmless_count,
        "undetected_count": undetected_count,
        "raw_response": raw_response,
    }


# ============================================================
# PROVIDER ROUTER
# ============================================================

def provider_lookup(ip: str) -> dict[str, Any]:
    """
    Route an IOC lookup to the configured provider.
    """

    provider = get_provider_name()

    if provider == "local":

        return local_provider_lookup(ip)

    if provider == "virustotal":

        return virustotal_provider_lookup(ip)

    return empty_result(
        ip,
        provider,
        "UNSUPPORTED_PROVIDER",
    )


# ============================================================
# CACHE
# ============================================================

def get_cached_threat_intelligence(
    db: Session,
    ip: str,
) -> ThreatIntelligence | None:

    provider = get_provider_name()

    record = (
        db.query(ThreatIntelligence)
        .filter(
            ThreatIntelligence.ioc == ip,
            ThreatIntelligence.ioc_type == "IP",
            ThreatIntelligence.provider == provider,
        )
        .order_by(
            ThreatIntelligence.last_checked.desc()
        )
        .first()
    )

    if record is None:

        return None

    if record.last_checked is None:

        return None

    now = datetime.now(timezone.utc)

    last_checked = record.last_checked

    if last_checked.tzinfo is None:

        last_checked = last_checked.replace(
            tzinfo=timezone.utc
        )

    expires_at = (
        last_checked
        + timedelta(
            hours=get_cache_hours()
        )
    )

    if now >= expires_at:

        return None

    return record


# ============================================================
# SERIALIZATION
# ============================================================

def serialize_threat_intelligence(
    record: ThreatIntelligence,
) -> dict[str, Any]:

    return {
        "id": record.id,
        "ioc": record.ioc,
        "ioc_type": record.ioc_type,
        "provider": record.provider,
        "status": record.status,
        "reputation": record.reputation,
        "reputation_score": record.reputation_score,
        "country": record.country,
        "asn": record.asn,
        "organization": record.organization,
        "malicious_count": record.malicious_count,
        "suspicious_count": record.suspicious_count,
        "harmless_count": record.harmless_count,
        "undetected_count": record.undetected_count,
        "raw_response": record.raw_response,
        "last_checked": (
            record.last_checked.isoformat()
            if record.last_checked
            else None
        ),
        "created_at": (
            record.created_at.isoformat()
            if record.created_at
            else None
        ),
        "updated_at": (
            record.updated_at.isoformat()
            if record.updated_at
            else None
        ),
    }


# ============================================================
# DATABASE SAVE
# ============================================================

def save_threat_intelligence(
    db: Session,
    result: dict[str, Any],
) -> ThreatIntelligence:

    ip = result["ioc"]

    provider = result.get(
        "provider",
        get_provider_name(),
    )

    # Provider-aware lookup.
    #
    # This prevents a cached "local" record from being
    # accidentally reused when VirusTotal is selected.

    record = (
        db.query(ThreatIntelligence)
        .filter(
            ThreatIntelligence.ioc == ip,
            ThreatIntelligence.ioc_type == "IP",
            ThreatIntelligence.provider == provider,
        )
        .first()
    )

    now = datetime.now(timezone.utc)

    if record is None:

        record = ThreatIntelligence(
            ioc=ip,
            ioc_type=result.get(
                "ioc_type",
                "IP",
            ),
            provider=provider,
            created_at=now,
        )

        db.add(record)

    record.provider = provider

    record.status = result.get(
        "status",
        "UNKNOWN",
    )

    record.reputation = result.get(
        "reputation"
    )

    record.reputation_score = result.get(
        "reputation_score"
    )

    record.country = result.get(
        "country"
    )

    record.asn = result.get(
        "asn"
    )

    record.organization = result.get(
        "organization"
    )

    record.malicious_count = result.get(
        "malicious_count",
        0,
    )

    record.suspicious_count = result.get(
        "suspicious_count",
        0,
    )

    record.harmless_count = result.get(
        "harmless_count",
        0,
    )

    record.undetected_count = result.get(
        "undetected_count",
        0,
    )

    record.raw_response = result.get(
        "raw_response"
    )

    record.last_checked = now
    record.updated_at = now

    db.commit()

    db.refresh(record)

    return record


# ============================================================
# SINGLE IOC LOOKUP
# ============================================================

def lookup_threat_intelligence(
    db: Session,
    ip: Any,
    force_refresh: bool = False,
) -> dict[str, Any]:

    normalized = normalize_ipv4(ip)

    if normalized is None:

        raise ValueError(
            "Invalid IPv4 address"
        )

    # --------------------------------------------------------
    # Cache lookup
    # --------------------------------------------------------

    if not force_refresh:

        cached = get_cached_threat_intelligence(
            db,
            normalized,
        )

        if cached:

            result = serialize_threat_intelligence(
                cached
            )

            result["cached"] = True

            return result

    # --------------------------------------------------------
    # Provider lookup
    # --------------------------------------------------------

    provider_result = provider_lookup(
        normalized
    )

    # --------------------------------------------------------
    # Persist result
    # --------------------------------------------------------

    record = save_threat_intelligence(
        db,
        provider_result,
    )

    result = serialize_threat_intelligence(
        record
    )

    result["cached"] = False

    return result


# ============================================================
# MULTIPLE IOC LOOKUP
# ============================================================

def lookup_multiple_ips(
    db: Session,
    ips: list[str],
    force_refresh: bool = False,
) -> list[dict[str, Any]]:

    results: list[dict[str, Any]] = []

    seen: set[str] = set()

    for ip in ips:

        normalized = normalize_ipv4(ip)

        if normalized is None:

            continue

        if normalized in seen:

            continue

        seen.add(normalized)

        try:

            result = lookup_threat_intelligence(
                db,
                normalized,
                force_refresh=force_refresh,
            )

            results.append(result)

        except ValueError:

            continue

    return results