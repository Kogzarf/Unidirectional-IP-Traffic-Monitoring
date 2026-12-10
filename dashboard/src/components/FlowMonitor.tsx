import type { FlowSummary } from "../types";

interface FlowMonitorProps {
  flows: FlowSummary[];
}

function formatBytes(value: number): string {
  if (value >= 1_000_000) return `${(value / 1_000_000).toFixed(1)} MB`;
  if (value >= 1_000) return `${(value / 1_000).toFixed(1)} KB`;
  return `${value} B`;
}

export function FlowMonitor({ flows }: FlowMonitorProps) {
  return (
    <div className="panel">
      <div className="panel-header">Recent Flows</div>
      <div className="flow-monitor">
        {flows.length === 0 ? <p className="flow-empty">Completed flows will appear here.</p> : flows.map((flow) => (
          <div className="flow-row" key={flow.flow_id}>
            <div className="flow-endpoints">
              <span>{flow.src_ip}:{flow.src_port}</span>
              <span className="flow-arrow">→</span>
              <span>{flow.dst_ip}:{flow.dst_port}</span>
            </div>
            <div className="flow-meta">
              <span>{flow.protocol}</span>
              <span>{flow.packet_count} packets</span>
              <span>{formatBytes(flow.byte_count)}</span>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}
