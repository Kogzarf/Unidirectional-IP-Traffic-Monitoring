import type { AlertStats, CaptureInfo, TrafficSummary } from "../types";

interface StatusBarProps {
  stats: AlertStats | null;
  replayStatus: string;
  mode: string;
  capture: CaptureInfo | null;
  traffic: TrafficSummary | null;
}

function formatCount(value: number | undefined | null): string {
  const n = value ?? 0;
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(1)}M`;
  if (n >= 1_000) return `${(n / 1_000).toFixed(1)}K`;
  return String(n);
}

export function StatusBar({ stats, replayStatus, mode, capture, traffic }: StatusBarProps) {
  const critical = stats?.by_severity?.CRITICAL ?? 0;
  const high = stats?.by_severity?.HIGH ?? 0;
  const total = stats?.total ?? 0;
  const threatTypes = stats?.by_threat_class ? Object.keys(stats.by_threat_class).length : 0;
  const isRunning = replayStatus === "STARTED";

  return (
    <div className="status-bar">
      <div className="stat">
        <span className="stat-label">Total Alerts</span>
        <span className={`stat-value ${critical + high > 0 ? "critical" : "success"}`}>{total}</span>
      </div>
      <div className="stat">
        <span className="stat-label">Critical</span>
        <span className="stat-value critical">{critical}</span>
      </div>
      <div className="stat">
        <span className="stat-label">High</span>
        <span className="stat-value high">{high}</span>
      </div>
      <div className="stat">
        <span className="stat-label">Packets</span>
        <span className="stat-value">{formatCount(traffic?.total_packets)}</span>
      </div>
      <div className="stat">
        <span className="stat-label">Flows</span>
        <span className="stat-value" style={{ color: "var(--purple)" }}>
          {formatCount(traffic?.total_flows)}
        </span>
      </div>
      <div className="stat">
        <span className="stat-label">Threat Types</span>
        <span className="stat-value" style={{ color: threatTypes > 0 ? "var(--purple)" : "var(--text-muted)" }}>{threatTypes}</span>
      </div>
      <div className="stat">
        <span className="stat-label">{mode === "LIVE" ? "Live Feed" : "Replay"}</span>
        <span className={`stat-value status-${replayStatus.toLowerCase()}`}>
          {isRunning && <span className="status-started">● {mode === "LIVE" ? "LIVE" : "RUNNING"}</span>}
          {replayStatus === "COMPLETED" && (
            <span className="status-completed">{capture?.mode === "wireshark" ? "CAPTURED" : "DONE"}</span>
          )}
          {replayStatus === "STOPPED" && <span className="status-stopped">IDLE</span>}
          {replayStatus === "ERROR" && <span className="status-error">ERR</span>}
          {!["STARTED", "COMPLETED", "STOPPED", "ERROR"].includes(replayStatus) && (
            <span className="status-stopped">{replayStatus}</span>
          )}
        </span>
      </div>
    </div>
  );
}