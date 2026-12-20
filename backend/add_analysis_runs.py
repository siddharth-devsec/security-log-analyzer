from sqlalchemy import Column, DateTime, Integer, String, create_engine
from sqlalchemy.sql import func

from backend.database import DATABASE_URL, Base


class AnalysisRun(Base):
    __tablename__ = "analysis_runs"

    id = Column(Integer, primary_key=True, index=True)

    run_id = Column(
        String(50),
        unique=True,
        nullable=False,
        index=True,
    )

    status = Column(
        String(30),
        nullable=False,
        default="RUNNING",
    )

    events_count = Column(
        Integer,
        nullable=False,
        default=0,
    )

    alerts_count = Column(
        Integer,
        nullable=False,
        default=0,
    )

    incidents_count = Column(
        Integer,
        nullable=False,
        default=0,
    )

    triggered_by = Column(
        String(100),
        nullable=True,
    )

    started_at = Column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )

    completed_at = Column(
        DateTime(timezone=True),
        nullable=True,
    )


print("Creating analysis_runs table...")

engine = create_engine(
    DATABASE_URL,
    pool_pre_ping=True,
)

Base.metadata.create_all(
    bind=engine,
    tables=[AnalysisRun.__table__],
)

print("analysis_runs table created successfully.")