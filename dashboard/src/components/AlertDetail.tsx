import type { Alert } from "../types";
import { ThreatBadge } from "./ThreatBadge";
import { ConfidenceBar } from "./ConfidenceBar";

interface AlertDetailProps {
  alert: Alert;
  onBack: () => void;
}

export function AlertDetail({ alert, onBack }: AlertDetailProps) {
  const evidence = alert.evidence || {};
  const isNormal = alert.activity_type === "NORMAL";

  return (
    <div className="alert-detail">
      <button className="back-btn" onClick={onBack}>
        &larr; Back
      </button>

      <div className="detail-title">
        <ThreatBadge threatClass={alert.threat_class} />
        <span className="severity-badge" data-severity={alert.severity}>
          {alert.severity}
        </span>
      </div>

      {/* Five-tuple */}
      <div className="detail-section">
        <div className="detail-section-header">Five-Tuple</div>
        <div className="detail-section-body">
          <div className="five-tuple-display">
            <span className="ip">{alert.source_ip || "?"}</span>
            <span className="port">:{alert.source_port ?? "?"}</span>
            <span className="arrow">&rarr;</span>
            <span className="ip">{alert.destination_ip || "?"}</span>
            <span className="port">:{alert.destination_port ?? "?"}</span>
            <span className="port">{alert.protocol || "?"}</span>
          </div>
        </div>
      </div>

      {/* Confidence */}
      <div className="detail-section">
        <div className="detail-section-header">{isNormal ? "Rule Evaluation" : "Confidence"}</div>
        <div className="detail-section-body">
          {isNormal ? <span className="normal-result">NORMAL — no detector threshold was triggered</span> : <ConfidenceBar value={alert.confidence} />}
        </div>
      </div>

      {/* Detector + Evidence */}
      <div className="detail-section">
        <div className="detail-section-header">{isNormal ? "Traffic Classification" : "Detection Evidence"}</div>
        <div className="detail-section-body">
          <div className="detail-row">
            <span className="label">{isNormal ? "Rule result" : "Detector"}</span>
            <span className="value">{alert.detector}</span>
          </div>
          {alert.flow_id && (
            <div className="detail-row">
              <span className="label">Flow ID</span>
              <span className="value">{alert.flow_id}</span>
            </div>
          )}
          {alert.incident_id && (
            <div className="detail-row">
              <span className="label">Incident</span>
              <span className="value">{alert.incident_id}</span>
            </div>
          )}
          {alert.occurrence_count > 1 && (
            <div className="detail-row">
              <span className="label">Occurrences</span>
              <span className="value">{alert.occurrence_count}</span>
            </div>
          )}
          <div className="detail-row">
            <span className="label">Visibility</span>
            <span className="value">{alert.visibility || "N/A"}</span>
          </div>
          <div className="detail-row">
            <span className="label">Payload Inspected</span>
            <span className="value">{alert.payload_inspected ? "Yes" : "No"}</span>
          </div>
        </div>
      </div>

      {/* Evidence details */}
      {Object.keys(evidence).length > 0 && (
        <div className="detail-section">
          <div className="detail-section-header">Evidence Details</div>
          <div className="detail-section-body">
            {Object.entries(evidence).map(([key, value]) => (
              <div key={key} className="detail-row">
                <span className="label">{key.replace(/_/g, " ")}</span>
                <span className="value">
                  {typeof value === "number" ? (value as number).toFixed(4) : String(value)}
                </span>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Limitations */}
      {alert.limitations.length > 0 && (
        <div className="detail-section">
          <div className="detail-section-header">Limitations</div>
          <div className="detail-section-body">
            {alert.limitations.map((l: string, i: number) => (
              <div key={i} className="limitation-item">
                <span>{l}</span>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
