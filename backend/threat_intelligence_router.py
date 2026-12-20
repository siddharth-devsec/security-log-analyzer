"""
Threat Intelligence API Router

Endpoints:

POST /api/threat-intelligence/lookup
GET  /api/threat-intelligence/{ip}
GET  /api/threat-intelligence
"""

from __future__ import annotations

import ipaddress
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from backend.database import get_db
from backend.threat_intelligence import (
    lookup_multiple_ips,
    lookup_threat_intelligence,
)


router = APIRouter(
    prefix="/api/threat-intelligence",
    tags=["Threat Intelligence"],
)


# ============================================================
# REQUEST SCHEMAS
# ============================================================

class ThreatIntelLookupRequest(BaseModel):
    ioc: str = Field(
        ...,
        min_length=1,
        max_length=255,
        description="IPv4 address to enrich",
    )

    ioc_type: str = Field(
        default="IP",
        max_length=50,
    )

    force_refresh: bool = False


# ============================================================
# VALIDATION
# ============================================================

def validate_ipv4(value: str) -> str:
    """
    Validate and normalize an IPv4 address.
    """

    value = value.strip()

    try:
        address = ipaddress.ip_address(value)

        if address.version != 4:
            raise ValueError

        return str(address)

    except ValueError:

        raise HTTPException(
            status_code=400,
            detail="Only valid IPv4 addresses are currently supported.",
        )


# ============================================================
# POST LOOKUP
# ============================================================

@router.post("/lookup")
def lookup_ioc(
    payload: ThreatIntelLookupRequest,
    db: Session = Depends(get_db),
) -> dict[str, Any]:

    if payload.ioc_type.upper() != "IP":

        raise HTTPException(
            status_code=400,
            detail="Only IOC type 'IP' is currently supported.",
        )

    ip = validate_ipv4(payload.ioc)

    try:

        result = lookup_threat_intelligence(
            db=db,
            ip=ip,
            force_refresh=payload.force_refresh,
        )

        return {
            "success": True,
            "data": result,
        }

    except ValueError as exc:

        raise HTTPException(
            status_code=400,
            detail=str(exc),
        )

    except Exception as exc:

        db.rollback()

        raise HTTPException(
            status_code=500,
            detail=f"Threat intelligence lookup failed: {exc}",
        )


# ============================================================
# GET SINGLE IOC
# ============================================================

@router.get("/{ip}")
def get_threat_intelligence(
    ip: str,
    force_refresh: bool = Query(
        default=False,
        description="Ignore cache and perform a fresh lookup",
    ),
    db: Session = Depends(get_db),
) -> dict[str, Any]:

    normalized_ip = validate_ipv4(ip)

    try:

        result = lookup_threat_intelligence(
            db=db,
            ip=normalized_ip,
            force_refresh=force_refresh,
        )

        return {
            "success": True,
            "data": result,
        }

    except ValueError as exc:

        raise HTTPException(
            status_code=400,
            detail=str(exc),
        )

    except Exception as exc:

        db.rollback()

        raise HTTPException(
            status_code=500,
            detail=f"Threat intelligence lookup failed: {exc}",
        )


# ============================================================
# GET MULTIPLE IOC RECORDS
# ============================================================

@router.get("")
def get_multiple_threat_intelligence(
    ips: str = Query(
        ...,
        description="Comma-separated IPv4 addresses",
    ),
    force_refresh: bool = Query(
        default=False,
        description="Ignore cache and perform fresh lookups",
    ),
    db: Session = Depends(get_db),
) -> dict[str, Any]:

    raw_ips = [
        item.strip()
        for item in ips.split(",")
        if item.strip()
    ]

    if not raw_ips:

        raise HTTPException(
            status_code=400,
            detail="At least one IP address is required.",
        )

    normalized_ips: list[str] = []

    for ip in raw_ips:

        normalized_ips.append(
            validate_ipv4(ip)
        )

    try:

        results = lookup_multiple_ips(
            db=db,
            ips=normalized_ips,
            force_refresh=force_refresh,
        )

        return {
            "success": True,
            "count": len(results),
            "data": results,
        }

    except Exception as exc:

        db.rollback()

        raise HTTPException(
            status_code=500,
            detail=f"Threat intelligence lookup failed: {exc}",
        )