import type { FlowSummary } from "../types";

interface MlPredictionsProps {
  flows: FlowSummary[];
}

function confidence(value: number | null): string {
  return typeof value === "number" ? `${(value * 100).toFixed(1)}%` : "—";
}

export function MlPredictions({ flows }: MlPredictionsProps) {
  return (
    <div className="panel">
      <div className="panel-header">ML Classifier Evidence</div>
      <div className="ml-evidence-note">
        Predictions use the trained Random Forest on completed flows. Rule alerts remain the live decision source.
      </div>
      <div className="ml-predictions">
        {flows.length === 0 ? <p className="flow-empty">Complete a replay or live flow to see a classifier result.</p> : flows.map((flow) => (
          <div className="ml-prediction-row" key={flow.flow_id}>
            <div className="ml-flow-id">{flow.src_ip}:{flow.src_port} → {flow.dst_ip}:{flow.dst_port}</div>
            {flow.ml_status === "PREDICTED" ? (
              <div className="ml-result">
                <span className="ml-prediction-label">{flow.ml_prediction}</span>
                <strong>{confidence(flow.ml_confidence)}</strong>
              </div>
            ) : (
              <div className="ml-pending">{flow.ml_error || flow.ml_status || "Pending evaluation"}</div>
            )}
            {flow.ml_model_version && <div className="ml-model-version">Model {flow.ml_model_version}</div>}
          </div>
        ))}
      </div>
    </div>
  );
}
