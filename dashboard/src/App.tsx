import { useState, useEffect, useCallback } from "react";
import type {
  Alert,
  AlertStats,
  CaptureInfo,
  CaptureInterface,
  DetectionStatus,
  FlowSummary,
  LivePacket,
  ModelStatus,
  Scenario,
  TrafficSummary,
} from "./types";
import {
  clearActivityLog,
  clearAlerts,
  createWebSocket,
  fetchAlerts,
  fetchFlows,
  fetchInterfaces,
  fetchScenarios,
  fetchStatus,
  startCapture,
  startReplay,
  stopCapture,
  stopReplay,
  uploadPcap,
} from "./api/client";
import { StatusBar } from "./components/StatusBar";
import { AlertList } from "./components/AlertList";
import { AlertDetail } from "./components/AlertDetail";
import { LiveCapture } from "./components/LiveCapture";
import { ReplayControls } from "./components/ReplayControls";
import { ThreatDistribution } from "./components/ThreatDistribution";
import { EngineStatus } from "./components/EngineStatus";
import { FlowMonitor } from "./components/FlowMonitor";
import { MlPredictions } from "./components/MlPredictions";
import { ModelScorecard } from "./components/ModelScorecard";
import "./App.css";

type DashboardPage = "monitor" | "replay" | "intelligence";

const pages: Array<{ id: DashboardPage; label: string; description: string }> = [
  { id: "monitor", label: "Live Monitor", description: "Capture live traffic and inspect the current traffic log." },
  { id: "replay", label: "Replay Lab", description: "Run supplied or imported PCAP scenarios independently." },
  { id: "intelligence", label: "Flow Intelligence", description: "Review completed flows, detection-engine health, and ML evidence." },
];

function getInitialTheme(): string {
  const saved = localStorage.getItem("unishield-theme");
  if (saved) return saved;
  return window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}

function App() {
  const [theme, setTheme] = useState(getInitialTheme);
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [selectedAlert, setSelectedAlert] = useState<Alert | null>(null);
  const [stats, setStats] = useState<AlertStats | null>(null);
  const [scenarios, setScenarios] = useState<Scenario[]>([]);
  const [replayStatus, setReplayStatus] = useState("STOPPED");
  const [mode, setMode] = useState("IDLE");
  const [currentPcap, setCurrentPcap] = useState<string | null>(null);
  const [importedPcap, setImportedPcap] = useState<string | null>(null);
  const [interfaces, setInterfaces] = useState<CaptureInterface[]>([]);
  const [wiresharkAvailable, setWiresharkAvailable] = useState(false);
  const [toolName, setToolName] = useState<string | null>(null);
  const [capture, setCapture] = useState<CaptureInfo | null>(null);
  const [traffic, setTraffic] = useState<TrafficSummary | null>(null);
  const [detection, setDetection] = useState<DetectionStatus | null>(null);
  const [model, setModel] = useState<ModelStatus | null>(null);
  const [flows, setFlows] = useState<FlowSummary[]>([]);
  const [livePackets, setLivePackets] = useState<LivePacket[]>([]);
  const [activePage, setActivePage] = useState<DashboardPage>("monitor");

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
    localStorage.setItem("unishield-theme", theme);
  }, [theme]);

  const toggleTheme = () => setTheme((t) => (t === "dark" ? "light" : "dark"));

  const loadAlerts = useCallback(async () => {
    try {
      const data = await fetchAlerts({ limit: 200 });
      setAlerts(data.alerts || []);
    } catch { /* backend offline */ }
  }, []);

  const loadStatus = useCallback(async () => {
    try {
      const data = await fetchStatus();
      setStats(data.alert_stats || null);
      setReplayStatus(data.replay_status || "STOPPED");
      setMode(data.mode || "IDLE");
      setCurrentPcap(data.mode === "REPLAY" ? data.source || data.pcap || null : null);
      setCapture(data.capture || null);
      setTraffic(data.traffic || null);
      setDetection(data.detection || null);
      setModel(data.model || null);
    } catch { /* backend offline */ }
  }, []);

  const loadInterfaces = useCallback(async () => {
    try {
      const d = await fetchInterfaces();
      setInterfaces(d.interfaces || []);
      setWiresharkAvailable(!!d.wireshark_available);
      setToolName(d.tool_name || null);
    } catch { /* backend offline */ }
  }, []);

  const loadFlows = useCallback(async () => {
    try {
      const data = await fetchFlows(200);
      setFlows(data.flows || []);
    } catch { /* backend offline */ }
  }, []);

  useEffect(() => {
    // Schedule the initial network sync after the effect commits. Each loader
    // updates state only after its asynchronous request completes.
    const startup = window.setTimeout(() => {
      void loadAlerts();
      void loadStatus();
      void fetchScenarios().then((d) => setScenarios(d.scenarios || [])).catch(() => {});
      void loadInterfaces();
      void loadFlows();
    }, 0);

    const ws = createWebSocket(
      (alert) => {
        setAlerts((prev) => [alert, ...prev].slice(0, 500));
        loadStatus();
        loadFlows();
      },
      (packets) => {
        setLivePackets((previous) => [...packets, ...previous].slice(0, 500));
      },
    );

    const interval = setInterval(() => {
      void loadStatus();
      void loadFlows();
    }, 1000);
    return () => {
      ws.close();
      clearInterval(interval);
      clearTimeout(startup);
    };
  }, [loadAlerts, loadStatus, loadInterfaces, loadFlows]);

  const handleStartReplay = async (pcap: string, speed: number) => {
    const result = await startReplay(pcap, speed);
    if (result?.error) return;
    setReplayStatus("STARTED");
    setMode("REPLAY");
    setCurrentPcap(pcap);
  };

  const handleStopReplay = async () => {
    await stopReplay();
    setReplayStatus("STOPPED");
  };

  const handleStartLive = async (options: {
    interface?: string;
    pcap_file?: string;
    bpf_filter?: string;
  }) => {
    const result = await startCapture(options);
    if (result?.error) {
      setCapture((prev) => ({ ...(prev || { mode: "idle", status: "ERROR" }), error: result.error }));
      return;
    }
    setReplayStatus("STARTED");
    setMode("LIVE");
    setLivePackets([]);
  };

  const handleStopLive = async () => {
    await stopCapture();
    setReplayStatus("STOPPED");
  };

  const handleClearLog = async () => {
    try {
      await clearAlerts();
    } catch { /* backend offline */ }
    setAlerts([]);
    setSelectedAlert(null);
  };

  const handleClearActivityLog = async () => {
    try {
      await clearActivityLog();
    } catch { /* backend offline */ }
    setAlerts([]);
    setFlows([]);
    setLivePackets([]);
    setSelectedAlert(null);
  };

  const handleImportPcap = async (file: File): Promise<string | undefined> => {
    const result = await uploadPcap(file);
    if (result?.error || !result?.pcap) {
      setCapture((prev) => ({ ...(prev || { mode: "replay", status: "ERROR" }), error: result?.error || "Upload failed" }));
      return undefined;
    }
    setImportedPcap(result.filename || file.name);
    return result.pcap;
  };

  return (
    <div className="app">
      <header className="app-header">
        <div className="logo">
          <svg className="logo-icon" viewBox="0 0 32 32" fill="none" xmlns="http://www.w3.org/2000/svg">
            <path d="M16 3L5 8v7c0 6.5 4.7 12.6 11 14 6.3-1.4 11-7.5 11-14V8L16 3z" fill="url(#shield-grad)" />
            <path d="M14 16l2 2 4-5" stroke="#fff" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
            <defs>
              <linearGradient id="shield-grad" x1="5" y1="3" x2="27" y2="29" gradientUnits="userSpaceOnUse">
                <stop stopColor="#3b82f6" />
                <stop offset="1" stopColor="#7c3aed" />
              </linearGradient>
            </defs>
          </svg>
          <h1>UniShield</h1>
        </div>
        <span className="subtitle">Unidirectional Network Security Monitor</span>
        <div className="header-actions">
          <button className="theme-toggle" onClick={toggleTheme} title="Toggle theme">
            {theme === "dark" ? "\u2600" : "\u263E"}
          </button>
        </div>
      </header>

      <StatusBar
        stats={stats}
        replayStatus={replayStatus}
        mode={mode}
        capture={capture}
        traffic={traffic}
      />

      <nav className="primary-nav" aria-label="Dashboard sections">
        {pages.map((page) => (
          <button
            key={page.id}
            className={activePage === page.id ? "nav-link active" : "nav-link"}
            onClick={() => setActivePage(page.id)}
          >
            {page.label}
          </button>
        ))}
      </nav>

      <main className="workspace">
        <div className="page-intro">
          <div>
            <p className="page-eyebrow">UniShield Console</p>
            <h2>{pages.find((page) => page.id === activePage)?.label}</h2>
            <p>{pages.find((page) => page.id === activePage)?.description}</p>
          </div>
          <span className="page-mode">
            {replayStatus === "STARTED" ? (mode === "LIVE" ? "LIVE" : "REPLAY") : replayStatus === "COMPLETED" ? "DONE" : replayStatus === "ERROR" ? "ERROR" : "READY"}
          </span>
        </div>

        {activePage === "monitor" && (
          <div className="monitor-layout">
            <aside className="monitor-controls">
              <LiveCapture
                interfaces={interfaces}
                wiresharkAvailable={wiresharkAvailable}
                toolName={toolName}
                status={replayStatus}
                mode={mode}
                capture={capture}
                onStart={handleStartLive}
                onStop={handleStopLive}
                onRefresh={loadInterfaces}
              />
            </aside>
            <section className="activity-surface" aria-label="Detection and traffic log">
              {selectedAlert ? (
                <AlertDetail alert={selectedAlert} onBack={() => setSelectedAlert(null)} />
              ) : (
                <AlertList
                  alerts={alerts}
                  flows={flows}
                  livePackets={livePackets}
                  onSelect={setSelectedAlert}
                  onClearAlerts={handleClearLog}
                  onClearLog={handleClearActivityLog}
                />
              )}
            </section>
          </div>
        )}

        {activePage === "replay" && (
          <div className="replay-layout">
            <ReplayControls
              scenarios={scenarios}
              replayStatus={replayStatus}
              mode={mode}
              currentPcap={currentPcap}
              importedPcap={importedPcap}
              onStart={handleStartReplay}
              onStop={handleStopReplay}
              onImport={handleImportPcap}
            />
            <ThreatDistribution stats={stats} />
          </div>
        )}

        {activePage === "intelligence" && (
          <div className="intelligence-layout">
            <ModelScorecard model={model} />
            <EngineStatus detection={detection} model={model} />
            <FlowMonitor flows={flows} />
            <MlPredictions flows={flows} />
          </div>
        )}
      </main>
    </div>
  );
}

export default App;
