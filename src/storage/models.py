"""SQLAlchemy ORM models — §32 of blueprint."""

from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy import Column, DateTime, Float, Integer, String, Text
from sqlalchemy.orm import DeclarativeBase


class Base(DeclarativeBase):
    pass


class FlowRecord(Base):
    __tablename__ = "flows"

    id = Column(Integer, primary_key=True, autoincrement=True)
    flow_id = Column(String(64), unique=True, index=True)
    recorded_at = Column(Float, nullable=True)
    first_seen = Column(Float)
    last_seen = Column(Float)
    src_ip = Column(String(45))
    dst_ip = Column(String(45))
    src_port = Column(Integer)
    dst_port = Column(Integer)
    protocol = Column(String(16))
    packet_count = Column(Integer)
    byte_count = Column(Integer)
    visibility = Column(String(32))
    label = Column(String(32), nullable=True)
    rule_verdict = Column(String(16), nullable=True)
    rule_threat_classes = Column(String(256), nullable=True)
    ml_status = Column(String(16), nullable=True)
    ml_prediction = Column(String(32), nullable=True)
    ml_confidence = Column(Float, nullable=True)
    ml_model_version = Column(String(64), nullable=True)
    ml_error = Column(String(256), nullable=True)


class AlertRecord(Base):
    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True, autoincrement=True)
    alert_id = Column(String(64), unique=True, index=True)
    timestamp = Column(Float)
    flow_id = Column(String(64), nullable=True)
    source_ip = Column(String(45), nullable=True)
    destination_ip = Column(String(45), nullable=True)
    source_port = Column(Integer, nullable=True)
    destination_port = Column(Integer, nullable=True)
    protocol = Column(String(16), nullable=True)
    threat_class = Column(String(32))
    severity = Column(String(16))
    confidence = Column(Float)
    detector = Column(String(64))
    evidence_json = Column(Text)
    incident_id = Column(String(64), nullable=True)
    visibility = Column(String(32), nullable=True)
    payload_inspected = Column(Integer, default=0)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(UTC))


class ScenarioRecord(Base):
    __tablename__ = "scenarios"

    id = Column(Integer, primary_key=True, autoincrement=True)
    scenario_id = Column(String(64), unique=True)
    name = Column(String(128))
    label = Column(String(32))
    source_file = Column(String(256))


class ModelRunRecord(Base):
    __tablename__ = "model_runs"

    id = Column(Integer, primary_key=True, autoincrement=True)
    model_version = Column(String(64))
    run_time = Column(DateTime)
    training_dataset = Column(String(256))
    metrics_json = Column(Text)
