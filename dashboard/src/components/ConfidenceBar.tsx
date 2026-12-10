export function ConfidenceBar({ value }: { value: number }) {
  const pct = Math.round(value * 100);
  let color = "var(--success)";
  if (pct >= 80) color = "var(--danger)";
  else if (pct >= 60) color = "var(--warning)";

  return (
    <div className="confidence-bar">
      <div className="confidence-track">
        <div className="confidence-fill" style={{ width: `${pct}%`, background: color }} />
      </div>
      <span className="confidence-text" style={{ color }}>{pct}%</span>
    </div>
  );
}
