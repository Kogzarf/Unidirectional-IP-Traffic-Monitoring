import type { ModelStatus } from "../types";

interface ModelScorecardProps {
  model: ModelStatus | null;
}

function percent(value: number | null | undefined): string {
  return typeof value === "number" ? `${(value * 100).toFixed(1)}%` : "—";
}

function count(value: number | null | undefined): string {
  return typeof value === "number" ? value.toLocaleString("en-US") : "—";
}

function splitLabel(value: string | null | undefined): string {
  if (value === "capture_separated_stratified_group") return "capture-separated holdout";
  if (value === "random_split_insufficient_capture_coverage") return "stratified holdout";
  return "holdout evaluation";
}

export function ModelScorecard({ model }: ModelScorecardProps) {
  const metrics = model?.metrics;
  const available = Boolean(model?.artifact_available && model?.inference_enabled);
  const stateLabel = !model ? "Loading status" : available ? "Shadow evaluation" : "Unavailable";
  const classLabel = metrics?.class_count ? `${metrics.class_count}-class` : "multi-class";

  return (
    <div className="panel model-scorecard">
      <div className="panel-header">Model Performance</div>
      <div className="model-scorecard-body">
        <div className="model-scorecard-intro">
          <div>
            <div className="model-eyebrow">Random Forest · Flow-based inference</div>
            <h2>Threat classifier</h2>
            <p>
              {classLabel} model evaluated on a {splitLabel(metrics?.split_strategy)}. ML output is
              shadow evidence and never creates or suppresses alerts.
            </p>
          </div>
          <span className={`model-state-pill ${available ? "is-ready" : "is-offline"}`}>
            {stateLabel}
          </span>
        </div>

        <div className="model-kpi-grid">
          <div className="model-kpi">
            <span>Accuracy</span>
            <strong>{percent(metrics?.accuracy)}</strong>
            <small>Holdout test</small>
          </div>
          <div className="model-kpi">
            <span>Macro F1</span>
            <strong>{percent(metrics?.f1_macro)}</strong>
            <small>Holdout test</small>
          </div>
          <div className="model-kpi">
            <span>CV Macro F1</span>
            <strong>{percent(metrics?.cv_f1_mean)}</strong>
            <small>
              {typeof metrics?.cv_f1_std === "number"
                ? `± ${(metrics.cv_f1_std * 100).toFixed(1)} pts`
                : "Cross-validation"}
            </small>
          </div>
          <div className="model-kpi">
            <span>Dataset</span>
            <strong>{count(metrics?.dataset_size)}</strong>
            <small>Balanced flows</small>
          </div>
        </div>

        <div className="model-detail-row">
          <div><span>Training</span><strong>{count(metrics?.training_samples)}</strong></div>
          <div><span>Validation</span><strong>{count(metrics?.validation_samples)}</strong></div>
          <div><span>Test</span><strong>{count(metrics?.test_samples)}</strong></div>
          <div><span>Classes</span><strong>{count(metrics?.class_count)}</strong></div>
          <div><span>Features</span><strong>{count(metrics?.feature_count)}</strong></div>
          <div><span>Precision</span><strong>{percent(metrics?.precision_macro)}</strong></div>
          <div><span>Recall</span><strong>{percent(metrics?.recall_macro)}</strong></div>
        </div>

        <div className="model-scorecard-footer">
          <span>Model {model?.artifact_version || model?.configured_version || "not loaded"}</span>
          <span>Random Forest · shadow mode</span>
          <span>Thresholds require environment-specific tuning.</span>
        </div>
      </div>
    </div>
  );
}
