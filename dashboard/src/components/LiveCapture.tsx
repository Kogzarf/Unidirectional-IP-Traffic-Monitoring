import { useState } from "react";
import type { CaptureInfo, CaptureInterface } from "../types";

interface LiveCaptureProps {
  interfaces: CaptureInterface[];
  wiresharkAvailable: boolean;
  toolName: string | null;
  status: string;
  mode: string;
  capture: CaptureInfo | null;
  onStart: (options: { interface?: string; pcap_file?: string; bpf_filter?: string }) => void;
  onStop: () => void;
  onRefresh: () => void;
}

function formatCount(value: number | null | undefined): string {
  const n = value ?? 0;
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(1)}M`;
  if (n >= 1_000) return `${(n / 1_000).toFixed(1)}K`;
  return String(n);
}

export function LiveCapture({
  interfaces,
  wiresharkAvailable,
  toolName,
  status,
  mode,
  capture,
  onStart,
  onStop,
  onRefresh,
}: LiveCaptureProps) {
  const [selectedInterface, setSelectedInterface] = useState("");
  const [bpfFilter, setBpfFilter] = useState("");
  const [pcapFile, setPcapFile] = useState("");
  const isRunning = status === "STARTED" || status === "RUNNING";
  const isLive = capture?.mode === "wireshark" || capture?.mode === "scapy" || capture?.mode === "pcap_tail";
  const isLiveRunning = isRunning && mode === "LIVE";
  const parser = capture?.parser;
  const parserDrops = parser
    ? (parser.dropped_no_ip || 0) +
      (parser.dropped_malformed || 0) +
      (parser.dropped_non_first_fragment || 0) +
      (parser.dropped_unsupported || 0)
    : 0;
  const queueCapacity = capture?.queue_capacity ?? 0;
  const queueDepth = capture?.queue_depth ?? 0;
  const queuePercent = queueCapacity > 0 ? Math.min(100, (queueDepth / queueCapacity) * 100) : 0;
  const protocols = Object.entries(capture?.protocols || {}).sort(([, a], [, b]) => b - a);

  const handleStart = () => {
    onStart({
      interface: pcapFile ? undefined : selectedInterface || undefined,
      pcap_file: pcapFile || undefined,
      bpf_filter: bpfFilter || undefined,
    });
  };

  return (
    <div className="panel">
      <div className="panel-header">Live Capture</div>
      <div className="panel-body live-capture-body">
        <div className="live-engine">
          <span className={`engine-dot ${wiresharkAvailable ? "ok" : "warn"}`} />
          <div className="live-engine-copy">
            <span className="live-engine-label">Capture engine</span>
            <strong>{wiresharkAvailable ? toolName || "Wireshark" : "Not detected"}</strong>
          </div>
          <button className="engine-refresh" onClick={onRefresh} disabled={isRunning}>
            Refresh
          </button>
        </div>

        {!wiresharkAvailable && (
          <p className="live-engine-hint">
            Install Npcap/Wireshark, or follow a PCAP file written by another capture tool.
          </p>
        )}

        <div className="live-form">
          <div className="live-field">
            <label>Interface</label>
            <select
              value={selectedInterface}
              onChange={(e) => setSelectedInterface(e.target.value)}
              disabled={isRunning || !!pcapFile}
            >
              <option value="">Select interface...</option>
              {interfaces.map((iface) => (
                <option key={iface.id} value={iface.id}>
                  {iface.name}
                  {iface.description && iface.description !== iface.name
                    ? ` — ${iface.description}`
                    : ""}
                </option>
              ))}
            </select>
          </div>

          <div className="live-field">
            <label>BPF filter <span>optional</span></label>
            <input
              className="live-input"
              value={bpfFilter}
              onChange={(e) => setBpfFilter(e.target.value)}
              placeholder="tcp or udp"
              disabled={isRunning}
            />
          </div>

          <div className="live-field">
            <label>Follow PCAP file <span>Wireshark-written classic PCAP</span></label>
            <input
              className="live-input"
              value={pcapFile}
              onChange={(e) => setPcapFile(e.target.value)}
              placeholder="C:\captures\live.pcap"
              disabled={isRunning}
            />
          </div>
        </div>

        <div className="live-actions">
          <button
            className="btn btn-start"
            onClick={handleStart}
            disabled={isRunning || (!selectedInterface && !pcapFile)}
          >
            Start live analysis
          </button>
          <button
            className="btn btn-stop"
            onClick={onStop}
            disabled={!isLiveRunning}
            title={isLiveRunning ? "Stop the active live capture" : "No live capture is currently running"}
          >
            Stop capture
          </button>
        </div>

        {isLive && (
          <div className="live-telemetry">
            <div className="live-telemetry-head">
              <span className={`live-state ${isLiveRunning ? "is-live" : ""}`}>
                <span className="live-state-dot" />
                {isLiveRunning ? "Capturing live" : "Capture idle"}
              </span>
              <span className="live-mode">{capture?.mode}</span>
            </div>

            <div className="live-metrics">
              <div className="live-metric">
                <span>Packets</span>
                <strong>{formatCount(capture?.packets_parsed)}</strong>
              </div>
              <div className="live-metric">
                <span>Rate</span>
                <strong>{(capture?.packets_per_second ?? 0).toFixed(1)}</strong>
                <small>pkt/s</small>
              </div>
              <div className={`live-metric ${(capture?.packets_dropped ?? 0) > 0 ? "has-warning" : ""}`}>
                <span>Dropped</span>
                <strong>{formatCount(capture?.packets_dropped)}</strong>
              </div>
              <div className={`live-metric ${(capture?.queue_dropped ?? 0) > 0 ? "has-warning" : ""}`}>
                <span>Queue loss</span>
                <strong>{formatCount(capture?.queue_dropped)}</strong>
              </div>
            </div>

            <div className="live-queue">
              <div className="live-queue-label">
                <span>Queue depth</span>
                <strong>{queueDepth} / {queueCapacity}</strong>
              </div>
              <div className="live-meter" role="progressbar" aria-valuenow={Math.round(queuePercent)} aria-valuemin={0} aria-valuemax={100}>
                <span className="live-meter-fill" style={{ width: `${queuePercent}%` }} />
              </div>
            </div>

            {protocols.length > 0 && (
              <div className="live-protocols">
                {protocols.map(([protocol, count]) => (
                  <span className="live-protocol-chip" key={protocol}>
                    {protocol}
                    <strong>{formatCount(count)}</strong>
                  </span>
                ))}
              </div>
            )}

            <div className={`live-parser-note ${parserDrops > 0 ? "has-warning" : ""}`}>
              <span>Parser drops</span>
              <strong>{formatCount(parserDrops)}</strong>
            </div>
          </div>
        )}

        {capture?.error && <div className="live-error">{capture.error}</div>}
      </div>
    </div>
  );
}
