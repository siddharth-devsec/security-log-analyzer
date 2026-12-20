
from sqlalchemy import inspect, text

from backend.database import engine

COLUMN_DEFINITIONS = {
    "base_risk_score": "INTEGER NULL",
    "risk_adjustment": "INTEGER NULL",
    "correlation_bonus": "INTEGER NULL DEFAULT 0",
    "threat_intelligence_reputation": "VARCHAR(50) NULL",
    "risk_enrichment_reason": "TEXT NULL",
}


def main():
    with engine.begin() as connection:
        inspector = inspect(connection)
        existing_columns = {
            column["name"]
            for column in inspector.get_columns("incidents")
        }

        added_columns = []

        for name, definition in COLUMN_DEFINITIONS.items():
            if name not in existing_columns:
                connection.execute(
                    text(
                        f"ALTER TABLE incidents "
                        f"ADD COLUMN {name} {definition}"
                    )
                )
                added_columns.append(name)

    print("Migration completed.")
    print("Added columns:", added_columns)


if __name__ == "__main__":
    main()
