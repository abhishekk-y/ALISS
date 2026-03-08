import { useState } from 'react';
import { useWebSocket } from './hooks/useWebSocket';
import Header from './components/Header';
import StatsBar from './components/StatsBar';
import NetworkScanner from './components/NetworkScanner';
import ProcessScanner from './components/ProcessScanner';
import LogScanner from './components/LogScanner';
import AlertsFeed from './components/AlertsFeed';
import ChatTerminal from './components/ChatTerminal';
import KillerX from './components/KillerX';
import AgentRoster from './components/AgentRoster';
import AegisEye from './components/AegisEye';
import ThreatIntel from './components/ThreatIntel';
import SystemMetrics from './components/SystemMetrics';
import PentestDashboard from './components/PentestDashboard';


export default function App() {
  const [showPentest, setShowPentest] = useState(false);
  const {
    connected,
    events,
    alerts,
    agents,
    networkData,
    processData,
    logData,
    investigation,
    actions,
    metrics,
    ctiData,
    physicalStatus,
    aegisXStatus,
    realThreats,
    threatAssessment,
    sendMessage,
  } = useWebSocket();

  return (
    <div style={{ display: 'flex', flexDirection: 'column', height: '100vh', background: 'var(--bg-deep)', overflow: 'hidden', position: 'relative' }}>
      {/* Scanline overlay */}
      <div className="scanline-overlay" style={{ position: 'absolute', top: 0, left: 0, right: 0, bottom: 0, pointerEvents: 'none', zIndex: 100 }} />

      {/* Header */}
      <Header connected={connected} agents={agents} alerts={alerts} metrics={metrics} onPentest={() => setShowPentest(true)} />

      {/* Stats Bar */}
      <StatsBar events={events} alerts={alerts} agents={agents} metrics={metrics} physicalStatus={physicalStatus} />

      {/* Main Grid — 3 rows, dense Bloomberg layout */}
      <div className="main-grid">
        {/* Row 1: Scanners + Alerts */}
        <NetworkScanner data={networkData} />
        <ProcessScanner data={processData} />
        <LogScanner data={logData} />
        <AlertsFeed alerts={alerts} />

        {/* Row 2: Aegis-X + CTI + Metrics + Alerts (continued) */}
        <AegisEye physicalStatus={physicalStatus} aegisXStatus={aegisXStatus} realThreats={realThreats} threatAssessment={threatAssessment} metrics={metrics} sendMessage={sendMessage} />
        <ThreatIntel ctiData={ctiData} />
        <SystemMetrics metrics={metrics} />

        {/* Row 3: Chat + Investigation (60-40) */}
        <ChatTerminal />
        <KillerX investigation={investigation} actions={actions} />
      </div>

      {/* Agent Roster */}
      <AgentRoster agents={agents} />

      {/* Pentest Dashboard Modal */}
      {showPentest && <PentestDashboard onClose={() => setShowPentest(false)} />}
    </div>
  );
}
