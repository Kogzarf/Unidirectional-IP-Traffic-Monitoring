import type { DetectionStatus, ModelStatus } from "../types";

interface EngineStatusProps {
  detection: DetectionStatus | null;
  model: ModelStatus | null;
}

export function EngineStatus({ detection, model }: EngineStatusProps) {
  return (
    <div className="panel">
      <div className="panel-header">Detection Engine</div>
      <div className="panel-body engine-status">
        <div><span>Runtime</span><strong>{detection?.mode || "Initializing"}</strong></div>
        <div><span>Rule detectors</span><strong>{detection?.detector_count ?? 0}</strong></div>
        <div><span>ARP observations</span><strong>{detection?.telemetry?.arp_frames ?? 0}</strong></div>
        <div><span>ARP visibility</span><strong>{detection?.telemetry?.arp_visibility || "not started"}</strong></div>
        <div><span>Ethernet visibility</span><strong>{detection?.telemetry?.ethernet_visibility || "not started"}</strong></div>
        <div><span>Classifier artifact</span><strong>{model?.artifact_available ? "Available" : "Not found"}</strong></div>
        <div><span>ML inference</span><strong>{model?.inference_enabled ? "Shadow mode" : "Unavailable"}</strong></div>
        {detection?.detectors?.length ? (
          <p className="engine-detectors">{detection.detectors.join(" · ")}</p>
        ) : <p className="engine-detectors">Start replay or live capture to initialize detectors.</p>}
        <p className="engine-note">Rule detectors remain the only source of security alerts.</p>
      </div>
    </div>
  );
}
