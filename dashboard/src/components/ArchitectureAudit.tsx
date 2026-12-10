export function ArchitectureAudit() {
  const items = [
    { label: "Detection Engine", value: "Rule + Isolation Forest", pass: true },
    { label: "Unidirectional", value: "Read-only capture", pass: true },
    { label: "Payload Inspection", value: "Disabled (0 packets)", pass: true },
    { label: "Feature Extraction", value: "7 modules, 88 features", pass: true },
    { label: "Correlation Engine", value: "Alert clustering", pass: true },
    { label: "Reproducibility", value: "Same PCAP → same results", pass: true },
  ];

  return (
    <div className="panel">
      <div className="panel-header">Architecture Audit</div>
      <div className="panel-body">
        <div className="audit-grid">
          {items.map((item) => (
            <div key={item.label} className="audit-item">
              <span className="audit-label">{item.label}</span>
              <span className={`audit-value ${item.pass ? "pass" : ""}`}>{item.value}</span>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
