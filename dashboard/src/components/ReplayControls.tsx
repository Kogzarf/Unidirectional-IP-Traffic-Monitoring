import { useState, useRef } from "react";
import type { Scenario } from "../types";

interface ReplayControlsProps {
  scenarios: Scenario[];
  replayStatus: string;
  mode: string;
  currentPcap: string | null;
  importedPcap: string | null;
  onStart: (pcap: string, speed: number) => void;
  onStop: () => void;
  onImport: (file: File) => Promise<string | undefined>;
}

export function ReplayControls({ scenarios, replayStatus, mode, currentPcap, importedPcap, onStart, onStop, onImport }: ReplayControlsProps) {
  const [selectedPcap, setSelectedPcap] = useState("");
  const [dragging, setDragging] = useState(false);
  const fileInputRef = useRef<HTMLInputElement>(null);
  const isRunning = replayStatus === "STARTED";
  const isReplayRunning = isRunning && mode === "REPLAY";

  const handleStart = () => {
    if (selectedPcap) {
      onStart(selectedPcap, 20);
    }
  };

  const handleFile = async (file: File) => {
    if (!file.name.toLowerCase().endsWith(".pcap")) return;
    const uploadedPcap = await onImport(file);
    if (uploadedPcap) setSelectedPcap(uploadedPcap);
  };

  const handleDrop = (e: React.DragEvent) => {
    e.preventDefault();
    setDragging(false);
    const file = e.dataTransfer.files[0];
    if (file) void handleFile(file);
  };

  const handleDragOver = (e: React.DragEvent) => {
    e.preventDefault();
    setDragging(true);
  };

  const handleDragLeave = () => setDragging(false);

  return (
    <div className="panel">
      <div className="panel-header">Replay</div>
      <div className="panel-body">
        <div className="control-row">
          <select
            value={selectedPcap}
            onChange={(e) => setSelectedPcap(e.target.value)}
            disabled={isRunning}
          >
            <option value="">{currentPcap ? `Last: ${currentPcap}` : "Select scenario..."}</option>
            {scenarios.map((s) => (
              <option key={s.pcap} value={s.pcap}>
                {s.name}
              </option>
            ))}
          </select>
          <button
            className="btn btn-start"
            onClick={handleStart}
            disabled={isRunning || !selectedPcap}
          >
            {isRunning && mode !== "REPLAY" ? "Live running" : "Start replay"}
          </button>
          <button
            className="btn btn-stop"
            onClick={onStop}
            disabled={!isReplayRunning}
            title={isReplayRunning ? "Stop the active replay" : "No replay is currently running"}
          >
            Stop
          </button>
        </div>
        <p className="control-help">
          {isReplayRunning
            ? "Replay is running. You can stop it at any time."
            : "The Stop control remains visible after a fast replay completes."}
        </p>

        {/* Import zone */}
        <div
          className={`import-zone ${dragging ? "dragging" : ""}`}
          onClick={() => fileInputRef.current?.click()}
          onDrop={handleDrop}
          onDragOver={handleDragOver}
          onDragLeave={handleDragLeave}
        >
          <div className="import-label">
            <span className="import-icon">{importedPcap ? "\u2705" : "\uD83D\uDCC1"}</span>
            <span>
              {importedPcap
                ? `Ready to replay: ${importedPcap}`
                : "Drop a classic .pcap file or click to browse"}
            </span>
          </div>
          <input
            ref={fileInputRef}
            type="file"
            accept=".pcap,application/vnd.tcpdump.pcap"
            onChange={(e) => {
              const file = e.target.files?.[0];
              if (file) void handleFile(file);
            }}
          />
        </div>
      </div>
    </div>
  );
}
