export interface Alert {
  alert_id: string;
  timestamp: number;
  recorded_at?: number | null;
  flow_id: string | null;
  source_ip: string | null;
  destination_ip: string | null;
  source_port: number | null;
  destination_port: number | null;
  protocol: string | null;
  threat_class: string;
  severity: string;
  confidence: number;
  detector: string;
  evidence: Record<string, any>;
  incident_id: string | null;
  visibility: string | null;
  payload_inspected: boolean;
  limitations: string[];
  occurrence_count: number;
  activity_type?: "ALERT" | "NORMAL" | "LIVE";
}

export interface AlertStats {
  total: number;
  by_severity: Record<string, number>;
  by_threat_class: Record<string, number>;
  avg_confidence: number;
}

export interface TrafficSummary {
  total_packets: number;
  total_bytes: number;
  arp_frames?: number;
  ethernet_frames?: number;
  total_flows: number;
  active_flows: number;
  closed_flows: number;
  packets_per_second: number;
  elapsed_seconds: number;
}

export interface CaptureInfo {
  mode: string;
  interface?: string | null;
  pcap_file?: string | null;
  tool?: string | null;
  status: string;
  error?: string | null;
  packets_read?: number;
  packets_parsed?: number;
  packets_dropped?: number;
  queue_dropped?: number;
  queue_capacity?: number;
  queue_depth?: number;
  bytes_read?: number;
  elapsed_seconds?: number;
  packets_per_second?: number;
  protocols?: Record<string, number>;
  engine_log?: string[];
  parser?: {
    packets_seen: number;
    packets_parsed: number;
    dropped_no_ip: number;
    dropped_malformed: number;
    dropped_non_first_fragment: number;
    dropped_unsupported: number;
  };
}

export interface CaptureInterface {
  id: string;
  name: string;
  device?: string;
  description?: string;
  ips?: string[];
}

export interface InterfaceResponse {
  wireshark_available: boolean;
  tool: string | null;
  tool_name: string | null;
  interfaces: CaptureInterface[];
}

export interface ReplayStatus {
  replay_status: string;
  mode: string;
  source: string | null;
  pcap: string | null;
  speed: number;
  error: string | null;
  alert_stats: AlertStats;
  traffic: TrafficSummary;
  capture: CaptureInfo | null;
  detection?: DetectionStatus;
  model?: ModelStatus;
}

export interface DetectorDetail {
  name: string;
  threat_class: string;
  data_source: string;
  requires_l2: boolean;
}

export interface TelemetryStatus {
  arp_frames?: number;
  ethernet_frames?: number;
  arp_visibility: string;
  ethernet_visibility: string;
  notes?: Record<string, string>;
}

export interface DetectionStatus {
  mode: string;
  active: boolean;
  detectors: string[];
  detector_details?: DetectorDetail[];
  detector_count: number;
  telemetry?: TelemetryStatus;
}

export interface ModelStatus {
  name: string;
  artifact_available: boolean;
  path: string | null;
  configured_version: string | null;
  artifact_version: string | null;
  feature_schema: string;
  artifact_feature_schema: string | null;
  runtime_enabled: boolean;
  runtime_mode: string;
  inference_enabled: boolean;
  decisioning_enabled: boolean;
  model_card_available: boolean;
  load_error: string | null;
  metrics: {
    accuracy?: number | null;
    f1_macro?: number | null;
    precision_macro?: number | null;
    recall_macro?: number | null;
    validation_f1_macro?: number | null;
    cv_f1_mean?: number | null;
    cv_f1_std?: number | null;
    training_samples?: number | null;
    validation_samples?: number | null;
    test_samples?: number | null;
    dataset_size?: number | null;
    feature_count?: number | null;
    class_count?: number | null;
    split_strategy?: string | null;
  };
  candidate_evaluation?: {
    available: boolean;
    status: string;
    path: string;
    balanced_test: { accuracy?: number | null; f1_macro?: number | null };
    natural_test: { accuracy?: number | null; f1_macro?: number | null };
  } | null;
}

export interface FlowSummary {
  flow_id: string;
  recorded_at: number | null;
  first_seen: number;
  last_seen: number;
  src_ip: string;
  dst_ip: string;
  src_port: number;
  dst_port: number;
  protocol: string;
  packet_count: number;
  byte_count: number;
  visibility: string;
  label: string | null;
  rule_verdict: "NORMAL" | "THREAT" | null;
  rule_threat_classes: string | null;
  ml_status: "PENDING" | "PREDICTED" | "UNAVAILABLE" | "ERROR" | null;
  ml_prediction: string | null;
  ml_confidence: number | null;
  ml_model_version: string | null;
  ml_error: string | null;
}

export interface LivePacket {
  packet_id: string;
  timestamp: number;
  recorded_at: number;
  flow_id: string | null;
  src_ip: string;
  dst_ip: string;
  src_port: number | null;
  dst_port: number | null;
  protocol: string;
  length: number;
  tcp_flags: string | null;
}

export interface Scenario {
  id: string;
  name: string;
  pcap: string;
}
