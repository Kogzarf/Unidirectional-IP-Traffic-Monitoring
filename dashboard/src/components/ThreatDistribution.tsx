import type { AlertStats } from "../types";

const THREAT_COLORS: Record<string, string> = {
  DDOS: "#ef4444",
  PORT_SCAN: "#f59e0b",
  C2_BEACON: "#8b5cf6",
  DNS_TUNNEL: "#06b6d4",
  DGA: "#ec4899",
  EXFILTRATION: "#f97316",
  ENCRYPTED_ANOMALY: "#a855f7",
  HOST_DISCOVERY: "#14b8a6",
  ARP_SPOOFING: "#f43f5e",
  IP_SPOOFING: "#eab308",
  LATERAL_MOVEMENT: "#6366f1",
};

const THREAT_LABELS: Record<string, string> = {
  DDOS: "DDoS",
  PORT_SCAN: "Port Scan",
  C2_BEACON: "C2 Beacon",
  DNS_TUNNEL: "DNS Tunnel",
  DGA: "DGA",
  EXFILTRATION: "Exfiltration",
  ENCRYPTED_ANOMALY: "Encrypted Anomaly",
  HOST_DISCOVERY: "Host Discovery",
  ARP_SPOOFING: "ARP Spoofing",
  IP_SPOOFING: "IP Spoofing",
  LATERAL_MOVEMENT: "Lateral Movement",
};

interface ThreatDistributionProps {
  stats: AlertStats | null;
}

export function ThreatDistribution({ stats }: ThreatDistributionProps) {
  const counts = stats?.by_threat_class || {};
  const entries = Object.entries(counts).sort((a, b) => b[1] - a[1]);
  const total = entries.reduce((sum, [, c]) => sum + c, 0);

  return (
    <div className="panel">
      <div className="panel-header">Threat Distribution</div>
      <div className="panel-body">
        {entries.length === 0 ? (
          <div style={{ color: "var(--text-muted)", fontSize: "0.82rem" }}>No threats detected</div>
        ) : (
          <div className="threat-legend">
            {entries.map(([cls, count]) => (
              <div key={cls} className="legend-item">
                <span
                  className="legend-dot"
                  style={{ background: THREAT_COLORS[cls] || "var(--text-muted)" }}
                />
                <span>{THREAT_LABELS[cls] || cls}</span>
                <span style={{ color: "var(--text-muted)", fontWeight: 600, fontSize: "0.7rem" }}>
                  {count} ({total > 0 ? Math.round((count / total) * 100) : 0}%)
                </span>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
