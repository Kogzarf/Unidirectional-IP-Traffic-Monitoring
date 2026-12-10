const THREAT_COLORS: Record<string, string> = {
  NORMAL: "#10b981",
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

export function ThreatBadge({ threatClass }: { threatClass: string }) {
  return (
    <span className="threat-pill">
      <span
        className="threat-dot"
        style={{ background: THREAT_COLORS[threatClass] || "var(--text-muted)" }}
      />
      {threatClass.replace(/_/g, " ")}
    </span>
  );
}
