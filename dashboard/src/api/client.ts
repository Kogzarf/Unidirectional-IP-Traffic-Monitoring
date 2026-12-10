const API_BASE = (import.meta.env.VITE_API_BASE || "http://127.0.0.1:8000").replace(/\/$/, "");
const WS_BASE = API_BASE.replace(/^http/, "ws");

async function jsonResponse(res: Response): Promise<any> {
  const body = await res.json().catch(() => ({ error: "Invalid server response" }));
  if (!res.ok && !body.error) body.error = `Request failed (${res.status})`;
  return body;
}

export async function fetchHealth(): Promise<any> {
  const res = await fetch(`${API_BASE}/health`);
  return res.json();
}

export async function fetchStatus(): Promise<any> {
  const res = await fetch(`${API_BASE}/status`);
  return res.json();
}

export async function fetchAlerts(params?: {
  limit?: number;
  offset?: number;
  threat_class?: string;
  severity?: string;
}): Promise<any> {
  const query = new URLSearchParams();
  if (params?.limit) query.set("limit", String(params.limit));
  if (params?.offset) query.set("offset", String(params.offset));
  if (params?.threat_class) query.set("threat_class", params.threat_class);
  if (params?.severity) query.set("severity", params.severity);
  const res = await fetch(`${API_BASE}/alerts?${query}`);
  return res.json();
}

export async function fetchAlert(id: string): Promise<any> {
  const res = await fetch(`${API_BASE}/alerts/${id}`);
  return res.json();
}

export async function fetchFlows(limit = 200): Promise<any> {
  const res = await fetch(`${API_BASE}/flows?limit=${limit}`);
  return jsonResponse(res);
}

export async function fetchScenarios(): Promise<any> {
  const res = await fetch(`${API_BASE}/scenarios`);
  return res.json();
}

export async function fetchInterfaces(): Promise<any> {
  const res = await fetch(`${API_BASE}/capture/interfaces`);
  return res.json();
}

export async function startCapture(options: {
  interface?: string;
  pcap_file?: string;
  bpf_filter?: string;
}): Promise<any> {
  const res = await fetch(`${API_BASE}/capture/start`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(options),
  });
  return jsonResponse(res);
}

export async function stopCapture(): Promise<any> {
  const res = await fetch(`${API_BASE}/capture/stop`, { method: "POST" });
  return jsonResponse(res);
}

export async function clearAlerts(): Promise<any> {
  const res = await fetch(`${API_BASE}/alerts/clear`, { method: "POST" });
  return jsonResponse(res);
}

export async function clearActivityLog(): Promise<any> {
  const res = await fetch(`${API_BASE}/activity/clear`, { method: "POST" });
  return jsonResponse(res);
}

export async function startReplay(pcap: string, speed: number): Promise<any> {
  const res = await fetch(`${API_BASE}/replay/start`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ pcap, speed }),
  });
  return jsonResponse(res);
}

export async function stopReplay(): Promise<any> {
  const res = await fetch(`${API_BASE}/replay/stop`, { method: "POST" });
  return jsonResponse(res);
}

export async function uploadPcap(file: File): Promise<any> {
  const res = await fetch(`${API_BASE}/replay/upload`, {
    method: "POST",
    headers: {
      "Content-Type": "application/vnd.tcpdump.pcap",
      "X-Filename": file.name,
    },
    body: file,
  });
  return jsonResponse(res);
}

export function createWebSocket(
  onAlert: (alert: any) => void,
  onPackets: (packets: any[]) => void,
): WebSocket {
  const ws = new WebSocket(`${WS_BASE}/ws/alerts`);
  ws.onmessage = (event) => {
    const data = JSON.parse(event.data);
    if (data.type === "ALERT") {
      onAlert(data.alert);
    } else if (data.type === "PACKETS" && Array.isArray(data.packets)) {
      onPackets(data.packets);
    }
  };
  ws.onerror = (err) => console.error("WebSocket error:", err);
  return ws;
}
