"""Database repository — CRUD operations for ORM models."""

from __future__ import annotations

import json
import logging
import time

from sqlalchemy import create_engine, delete, func, select
from sqlalchemy.orm import sessionmaker

from src.storage.models import AlertRecord, Base, FlowRecord

logger = logging.getLogger(__name__)


class Repository:
    """SQLite-backed repository for flows and alerts."""

    def __init__(self, db_url: str = "sqlite:///unishield.db"):
        # Alert persistence is delegated off the packet-processing event loop.
        # SQLite connections therefore need explicit cross-thread permission;
        # each repository operation still uses its own short-lived session.
        connect_args = {"check_same_thread": False} if db_url.startswith("sqlite") else {}
        self.engine = create_engine(db_url, echo=False, connect_args=connect_args)
        Base.metadata.create_all(self.engine)
        self._ensure_indexes()
        self.SessionLocal = sessionmaker(bind=self.engine)

    def _ensure_indexes(self) -> None:
        """Create indexes and perform additive SQLite migrations safely."""
        with self.engine.begin() as connection:
            connection.exec_driver_sql(
                "CREATE INDEX IF NOT EXISTS ix_alerts_timestamp_desc ON alerts (timestamp DESC)"
            )
            connection.exec_driver_sql(
                "CREATE INDEX IF NOT EXISTS ix_alerts_created_at_desc ON alerts (created_at DESC)"
            )
            connection.exec_driver_sql(
                "CREATE INDEX IF NOT EXISTS ix_alerts_filters ON alerts (threat_class, severity, timestamp DESC)"
            )
            if self.engine.dialect.name == "sqlite":
                existing = {
                    row[1] for row in connection.exec_driver_sql("PRAGMA table_info(flows)").fetchall()
                }
                additions = {
                    "recorded_at": "FLOAT",
                    "rule_verdict": "VARCHAR(16)",
                    "rule_threat_classes": "VARCHAR(256)",
                    "ml_status": "VARCHAR(16)",
                    "ml_prediction": "VARCHAR(32)",
                    "ml_confidence": "FLOAT",
                    "ml_model_version": "VARCHAR(64)",
                    "ml_error": "VARCHAR(256)",
                }
                for column, definition in additions.items():
                    if column not in existing:
                        connection.exec_driver_sql(
                            f"ALTER TABLE flows ADD COLUMN {column} {definition}"
                        )

    def save_alert(self, alert_dict: dict) -> None:
        """Save an alert event to the database."""
        with self.SessionLocal() as session:
            record = session.execute(
                select(AlertRecord).where(AlertRecord.alert_id == alert_dict.get("alert_id"))
            ).scalar_one_or_none()
            if record is None:
                record = AlertRecord(alert_id=alert_dict.get("alert_id"))
                session.add(record)

            record.timestamp = alert_dict.get("timestamp")
            record.flow_id = alert_dict.get("flow_id")
            record.source_ip = alert_dict.get("source_ip")
            record.destination_ip = alert_dict.get("destination_ip")
            record.source_port = alert_dict.get("source_port")
            record.destination_port = alert_dict.get("destination_port")
            record.protocol = alert_dict.get("protocol")
            record.threat_class = alert_dict.get("threat_class")
            record.severity = alert_dict.get("severity")
            record.confidence = alert_dict.get("confidence")
            record.detector = alert_dict.get("detector")
            record.evidence_json = json.dumps(alert_dict.get("evidence", {}))
            record.incident_id = alert_dict.get("incident_id")
            record.visibility = alert_dict.get("visibility")
            record.payload_inspected = 1 if alert_dict.get("payload_inspected") else 0
            session.commit()

    def get_alerts(
        self,
        limit: int = 100,
        offset: int = 0,
        threat_class: str | None = None,
        severity: str | None = None,
    ) -> list[dict]:
        with self.SessionLocal() as session:
            query = select(AlertRecord)
            if threat_class:
                query = query.where(AlertRecord.threat_class == threat_class)
            if severity:
                query = query.where(AlertRecord.severity == severity)
            records = session.execute(
                query.order_by(AlertRecord.created_at.desc()).offset(offset).limit(limit)
            ).scalars().all()
            return [self._alert_to_dict(r) for r in records]

    def count_alerts(
        self, threat_class: str | None = None, severity: str | None = None
    ) -> int:
        with self.SessionLocal() as session:
            query = select(func.count(AlertRecord.id))
            if threat_class:
                query = query.where(AlertRecord.threat_class == threat_class)
            if severity:
                query = query.where(AlertRecord.severity == severity)
            return int(session.execute(query).scalar_one())

    def clear_alerts(self) -> int:
        """Delete persisted alerts and return how many rows were removed."""
        with self.SessionLocal() as session:
            result = session.execute(delete(AlertRecord))
            session.commit()
            return int(result.rowcount or 0)

    def clear_flows(self) -> int:
        """Delete completed-flow history and return the number of rows removed."""
        with self.SessionLocal() as session:
            result = session.execute(delete(FlowRecord))
            session.commit()
            return int(result.rowcount or 0)

    def alert_stats(self) -> dict:
        """Summarize persisted alert history for the status dashboard."""
        with self.SessionLocal() as session:
            total = int(session.execute(select(func.count(AlertRecord.id))).scalar_one())
            if total == 0:
                return {"total": 0, "by_severity": {}, "by_threat_class": {}, "avg_confidence": 0.0}
            severity_rows = session.execute(
                select(AlertRecord.severity, func.count(AlertRecord.id)).group_by(AlertRecord.severity)
            ).all()
            class_rows = session.execute(
                select(AlertRecord.threat_class, func.count(AlertRecord.id)).group_by(AlertRecord.threat_class)
            ).all()
            average = session.execute(select(func.avg(AlertRecord.confidence))).scalar_one()
            return {
                "total": total,
                "by_severity": {str(name): int(count) for name, count in severity_rows},
                "by_threat_class": {str(name): int(count) for name, count in class_rows},
                "avg_confidence": float(average or 0.0),
            }

    def get_alert_by_id(self, alert_id: str) -> dict | None:
        with self.SessionLocal() as session:
            record = session.execute(
                select(AlertRecord).where(AlertRecord.alert_id == alert_id)
            ).scalar_one_or_none()
            return self._alert_to_dict(record) if record else None

    def save_flow(self, flow_dict: dict) -> None:
        with self.SessionLocal() as session:
            record = session.execute(
                select(FlowRecord).where(FlowRecord.flow_id == flow_dict.get("flow_id"))
            ).scalar_one_or_none()
            if record is None:
                record = FlowRecord(flow_id=flow_dict.get("flow_id"))
                session.add(record)
            record.recorded_at = time.time()
            record.first_seen = flow_dict.get("first_seen")
            record.last_seen = flow_dict.get("last_seen")
            record.src_ip = flow_dict.get("src_ip")
            record.dst_ip = flow_dict.get("dst_ip")
            record.src_port = flow_dict.get("src_port")
            record.dst_port = flow_dict.get("dst_port")
            record.protocol = flow_dict.get("protocol")
            record.packet_count = flow_dict.get("packet_count")
            record.byte_count = flow_dict.get("byte_count")
            record.visibility = flow_dict.get("visibility")
            record.label = flow_dict.get("label")
            record.rule_verdict = flow_dict.get("rule_verdict")
            record.rule_threat_classes = flow_dict.get("rule_threat_classes")
            record.ml_status = flow_dict.get("ml_status")
            record.ml_prediction = flow_dict.get("ml_prediction")
            record.ml_confidence = flow_dict.get("ml_confidence")
            record.ml_model_version = flow_dict.get("ml_model_version")
            record.ml_error = flow_dict.get("ml_error")
            session.commit()

    def get_flows(self, limit: int = 100, offset: int = 0) -> list[dict]:
        with self.SessionLocal() as session:
            records = session.execute(
                select(FlowRecord)
                .order_by(FlowRecord.recorded_at.desc(), FlowRecord.last_seen.desc())
                .offset(offset)
                .limit(limit)
            ).scalars().all()
            return [self._flow_to_dict(record) for record in records]

    def count_flows(self) -> int:
        with self.SessionLocal() as session:
            return int(session.execute(select(func.count(FlowRecord.id))).scalar_one())

    def _alert_to_dict(self, record: AlertRecord) -> dict:
        return {
            "alert_id": record.alert_id,
            "timestamp": record.timestamp,
            "recorded_at": record.created_at.timestamp() if record.created_at else None,
            "flow_id": record.flow_id,
            "source_ip": record.source_ip,
            "destination_ip": record.destination_ip,
            "source_port": record.source_port,
            "destination_port": record.destination_port,
            "protocol": record.protocol,
            "threat_class": record.threat_class,
            "severity": record.severity,
            "confidence": record.confidence,
            "detector": record.detector,
            "evidence": json.loads(record.evidence_json) if record.evidence_json else {},
            "incident_id": record.incident_id,
            "visibility": record.visibility,
            "payload_inspected": bool(record.payload_inspected),
        }

    @staticmethod
    def _flow_to_dict(record: FlowRecord) -> dict:
        return {
            "flow_id": record.flow_id,
            "recorded_at": record.recorded_at,
            "first_seen": record.first_seen,
            "last_seen": record.last_seen,
            "src_ip": record.src_ip,
            "dst_ip": record.dst_ip,
            "src_port": record.src_port,
            "dst_port": record.dst_port,
            "protocol": record.protocol,
            "packet_count": record.packet_count,
            "byte_count": record.byte_count,
            "visibility": record.visibility,
            "label": record.label,
            "rule_verdict": record.rule_verdict,
            "rule_threat_classes": record.rule_threat_classes,
            "ml_status": record.ml_status,
            "ml_prediction": record.ml_prediction,
            "ml_confidence": record.ml_confidence,
            "ml_model_version": record.ml_model_version,
            "ml_error": record.ml_error,
        }
