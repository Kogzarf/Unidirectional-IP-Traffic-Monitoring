import { useMemo, useState } from "react";
import type { Alert, FlowSummary, LivePacket } from "../types";
import { ThreatBadge } from "./ThreatBadge";
import { ConfidenceBar } from "./ConfidenceBar";

interface AlertListProps {
  alerts: Alert[];
  flows: FlowSummary[];
  livePackets: LivePacket[];
  onSelect: (alert: Alert) => void;
  onClearAlerts: () => void;
  onClearLog: () => void;
}

function formatBytes(value: number): string {
  if (value >= 1_000_000) return `${(value / 1_000_000).toFixed(1)} MB`;
  if (value >= 1_000) return `${(value / 1_000).toFixed(1)} KB`;
  return `${value} B`;
}

function formatRecordedTime(value: number | null | undefined): string {
  if (!value) return "—";
  return new Date(value * 1000).toLocaleString([], {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

function normalActivity(flow: FlowSummary): Alert {
  return {
    alert_id: `FLOW-${flow.flow_id}`,
    timestamp: flow.last_seen,
    recorded_at: flow.recorded_at ?? flow.last_seen,
    flow_id: flow.flow_id,
    source_ip: flow.src_ip,
    destination_ip: flow.dst_ip,
    source_port: flow.src_port,
    destination_port: flow.dst_port,
    protocol: flow.protocol,
    threat_class: "NORMAL",
    severity: "INFO",
    confidence: 0,
    detector: "rule_engine (no match)",
    evidence: {
      packet_count: flow.packet_count,
      byte_count: flow.byte_count,
      transfer_size: formatBytes(flow.byte_count),
      rule_verdict: "NORMAL",
      ml_prediction: flow.ml_prediction ?? "Pending",
      ml_confidence: flow.ml_confidence ?? "Pending",
    },
    incident_id: null,
    visibility: flow.visibility,
    payload_inspected: false,
    limitations: ["No rule detector threshold was triggered for this completed flow."],
    occurrence_count: 1,
    activity_type: "NORMAL",
  };
}

function livePacketActivity(packet: LivePacket): Alert {
  const flagText = packet.tcp_flags ? ` ${packet.tcp_flags}` : "";
  return {
    alert_id: `PACKET-${packet.packet_id}`,
    timestamp: packet.timestamp,
    recorded_at: packet.recorded_at,
    flow_id: packet.flow_id,
    source_ip: packet.src_ip,
    destination_ip: packet.dst_ip,
    source_port: packet.src_port,
    destination_port: packet.dst_port,
    protocol: packet.protocol,
    threat_class: "NORMAL",
    severity: "INFO",
    confidence: 0,
    detector: `live_packet (${packet.protocol}${flagText}, ${formatBytes(packet.length)})`,
    evidence: {
      packet_length: packet.length,
      tcp_flags: packet.tcp_flags || "None",
      observation: "Live packet metadata; final flow verdict follows when the flow closes.",
    },
    incident_id: null,
    visibility: null,
    payload_inspected: false,
    limitations: ["Live packet observation; final flow classification is pending."],
    occurrence_count: 1,
    activity_type: "LIVE",
  };
}

export function AlertList({
  alerts,
  flows,
  livePackets,
  onSelect,
  onClearAlerts,
  onClearLog,
}: AlertListProps) {
  const [severity, setSeverity] = useState("ALL");
  const [threat, setThreat] = useState("ALL");
  const activities = useMemo(() => {
    const alertFlowIds = new Set(alerts.flatMap((alert) => alert.flow_id ? [alert.flow_id] : []));
    const normalFlows = flows.filter((flow) =>
      !alertFlowIds.has(flow.flow_id) && (flow.rule_verdict === "NORMAL" || flow.rule_verdict === null),
    );
    return [
      ...alerts.map((alert) => ({ ...alert, activity_type: "ALERT" as const })),
      ...normalFlows.map(normalActivity),
      ...livePackets.map(livePacketActivity),
    ].sort(
      (first, second) => (second.recorded_at ?? second.timestamp) - (first.recorded_at ?? first.timestamp),
    );
  }, [alerts, flows, livePackets]);
  const visibleActivities = useMemo(
    () => activities.filter((activity) =>
      (severity === "ALL" || activity.severity === severity) &&
      (threat === "ALL" || activity.threat_class === threat),
    ),
    [activities, severity, threat],
  );
  const threatClasses = useMemo(
    () => [...new Set(activities.map((activity) => activity.threat_class))].sort(),
    [activities],
  );

  return (
    <>
      <div className="alert-list-header">
        <h2>Detection &amp; Traffic Log</h2>
        <div style={{ display: "flex", alignItems: "center", gap: "0.5rem" }}>
          <span className="alert-count">{activities.length}</span>
          {alerts.length > 0 && (
            <button className="btn btn-secondary" onClick={onClearAlerts} style={{ padding: "0.3rem 0.6rem", fontSize: "0.7rem" }}>
              Clear Threat Alerts
            </button>
          )}
          <button className="btn btn-secondary" onClick={onClearLog} style={{ padding: "0.3rem 0.6rem", fontSize: "0.7rem" }}>
            Clear Log
          </button>
        </div>
      </div>

      <p className="activity-log-note">
        Live packets arrive within about 100 ms. Closed flows retain the final NORMAL or THREAT verdict.
      </p>

      <div className="alert-filters">
        <select aria-label="Filter by severity" value={severity} onChange={(event) => setSeverity(event.target.value)}>
          <option value="ALL">All severities</option>
          <option value="CRITICAL">Critical</option>
          <option value="HIGH">High</option>
          <option value="MEDIUM">Medium</option>
          <option value="LOW">Low</option>
          <option value="INFO">Normal traffic</option>
        </select>
        <select aria-label="Filter by result" value={threat} onChange={(event) => setThreat(event.target.value)}>
          <option value="ALL">All results</option>
          {threatClasses.map((threatClass) => <option key={threatClass} value={threatClass}>{threatClass.replace(/_/g, " ")}</option>)}
        </select>
      </div>

      {visibleActivities.length === 0 ? (
        <div className="no-alerts">
          <div className="icon">&#9878;</div>
          <p>{activities.length === 0 ? "No live packets or completed flows yet" : "No traffic matches these filters"}</p>
          {activities.length === 0 && <p style={{ fontSize: "0.72rem" }}>Start live capture or replay a scenario</p>}
        </div>
      ) : (
        <div style={{ overflowX: "auto" }}>
          <table className="alert-table">
            <thead>
              <tr>
                <th>S. No.</th>
                <th>Recorded</th>
                <th>Result</th>
                <th>Severity</th>
                <th>Confidence</th>
                <th>Source</th>
                <th>Rule result</th>
              </tr>
            </thead>
            <tbody>
              {visibleActivities.map((activity, index) => (
                <tr key={activity.alert_id} onClick={() => onSelect(activity)}>
                  <td style={{ color: "var(--text-muted)" }}>{visibleActivities.length - index}</td>
                  <td style={{ color: "var(--text-muted)", fontVariantNumeric: "tabular-nums" }}>
                    {formatRecordedTime(activity.recorded_at ?? activity.timestamp)}
                  </td>
                  <td><ThreatBadge threatClass={activity.threat_class} /></td>
                  <td>
                    <span className="severity-badge" data-severity={activity.severity}>
                      {activity.severity}
                    </span>
                  </td>
                  <td style={{ minWidth: 120 }}>
                    {activity.activity_type === "ALERT" ? <ConfidenceBar value={activity.confidence} /> : (
                      <span className="normal-result">{activity.activity_type === "LIVE" ? "Observed" : "No rule hit"}</span>
                    )}
                  </td>
                  <td className="ip-addr">{activity.source_ip || "\u2014"}</td>
                  <td style={{ color: "var(--text-muted)", fontSize: "0.78rem" }}>{activity.detector || "\u2014"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}
