import { useState, useEffect } from 'react';
import PentestToolbox from './PentestToolbox';
import WipeXModal from './WipeXModal';

const API = 'http://localhost:3001';

export default function Header({ connected, agents, alerts, metrics, onPentest }) {
    const [time, setTime] = useState(new Date());
    const [showMenu, setShowMenu] = useState(false);
    const [searchQuery, setSearchQuery] = useState('');
    const [activePanel, setActivePanel] = useState('DASHBOARD');
    const [showPentestModal, setShowPentestModal] = useState(false);
    const [showWipeXModal, setShowWipeXModal] = useState(false);

    useEffect(() => {
        const t = setInterval(() => setTime(new Date()), 1000);
        return () => clearInterval(t);
    }, []);

    const criticalCount = (alerts || []).filter(a => a.severity === 'critical').length;
    const warningCount = (alerts || []).filter(a => a.severity === 'warning').length;
    const threatIndex = Math.min(10, criticalCount * 3 + warningCount);
    const agentsOnline = (agents || []).filter(a => a.status !== 'OFFLINE').length;

    const startDemo = async () => {
        try { await fetch(`${API}/api/demo`, { method: 'POST' }); } catch (e) { console.error(e); }
    };

    const checkSystemStatus = async () => {
        try {
            const [backendRes, logRes] = await Promise.all([
                fetch(`${API}/api/status`),
                fetch(`${API}/api/logs/summary`)
            ]);
            if (backendRes.ok) {
                const backendStatus = await backendRes.json();
                alert(`✅ BACKEND ONLINE\nUptime: ${Math.floor((backendStatus.uptime || 0) / 60)} min\nAgents: ${(agents || []).length}\nAlerts: ${(alerts || []).length}\nStatus: OPERATIONAL`);
            } else {
                alert('❌ Backend unreachable');
            }
        } catch (e) {
            alert(`❌ System status error: ${e.message}`);
        }
        setShowMenu(false);
    };

    const generateReport = async () => {
        try {
            const res = await fetch(`${API}/api/logs/export`);
            if (res.ok) {
                const blob = await res.blob();
                const url = URL.createObjectURL(blob);
                const a = document.createElement('a');
                a.href = url;
                a.download = `ALISS-Report-${new Date().toISOString().slice(0,10)}.json`;
                a.click();
                alert('✅ Report exported successfully');
            }
        } catch (e) {
            alert(`Report generation error: ${e.message}`);
        }
        setShowMenu(false);
    };

    const viewAgentMetrics = () => {
        const onlineAgents = (agents || []).filter(a => a.status === 'ONLINE').length;
        const totalAgents = (agents || []).length;
        alert(`🤖 AGENT CONSOLE\n\nOnline: ${onlineAgents}/${totalAgents}\nCritical Alerts: ${criticalCount}\nWarning Alerts: ${warningCount}\nThreat Index: ${threatIndex}/10\n\nAgent Status:\n${(agents || []).map(a => `${a.name}: ${a.status}`).join('\n')}`);
        setShowMenu(false);
    };

    const menuItems = [
        { label: 'DASHBOARD', icon: '📊', action: () => { setActivePanel('DASHBOARD'); setShowMenu(false); } },
        { label: 'NETWORK SCAN', icon: '🌐', action: () => { setActivePanel('NETWORK'); setShowMenu(false); } },
        { label: 'THREAT INTEL', icon: '⚠️', action: () => { setActivePanel('THREATS'); setShowMenu(false); } },
        { label: 'PENTESTING TOOLKIT', icon: '⚔️', action: () => { setShowPentestModal(true); setShowMenu(false); } },
        { label: 'WIPEX DATA WIPE', icon: '🧹', action: () => { setShowWipeXModal(true); setShowMenu(false); } },
        { label: 'SYSTEM STATUS', icon: '✓', action: checkSystemStatus },
        { label: 'AGENT CONSOLE', icon: '🤖', action: viewAgentMetrics },
        { label: 'EXPORT REPORT', icon: '💾', action: generateReport },
        { label: 'DOCUMENTATION', icon: '📖', action: () => { alert('ALISS Terminal V1.0\n\nPipeline: Node.js Backend (Port 3001) -> Express API -> WebSocket -> React Frontend (Port 5173)\n\nCore Agents:\n• H.A.W.K - Threat Detection\n• I.R.I.S - Identity Resolution\n• AEGIS-X - Physical-Cyber Correlation\n• SCRIBE - Event Logging\n• VULANNER - Vulnerability Analysis\n• TOOLMASTER - Exploit Automation\n\nExternal Tools: 14 Pentesting Tools\nAuto-Execution: AI-Driven Threat Response'); setShowMenu(false); } },
        { label: 'API ENDPOINTS', icon: '🔌', action: () => { alert('Available API Endpoints:\n\n/api/status - System health\n/api/logs/* - Logging endpoints\n/api/external-tools - Tool registry\n/api/agents - Agent status\n/api/events - Event stream\n/api/alerts - Alert feed\n\nWebSocket: ws://localhost:3001\nEvent Types: threat_detected, tool_executed, lockdown_triggered'); setShowMenu(false); } },
    ];

    return (
        <div className="app-header">
            <div style={{ display: 'flex', alignItems: 'center', gap: '12px', flex: 1 }}>
                <div className="logo">
                    <span className="logo-text">ALISS TERMINAL</span>
                    <span className="live-badge">
                        <span className={`pulse-dot ${connected ? 'green' : 'red'}`}></span>
                        {connected ? 'LIVE' : 'OFFLINE'}
                    </span>
                </div>

                {/* Navigation Menu Button */}
                <div style={{ position: 'relative' }}>
                    <button
                        className="btn"
                        onClick={() => setShowMenu(!showMenu)}
                        style={{
                            fontSize: '9px',
                            padding: '5px 10px',
                            background: showMenu ? 'var(--highlight)' : 'transparent',
                            borderColor: showMenu ? 'var(--green)' : 'var(--border)'
                        }}
                        title="Navigation Menu"
                    >
                        MENU
                    </button>

                    {/* Dropdown Menu */}
                    {showMenu && (
                        <div style={{
                            position: 'absolute',
                            top: '100%',
                            left: 0,
                            background: 'var(--bg-panel)',
                            border: '1px solid var(--border)',
                            borderRadius: '3px',
                            minWidth: '200px',
                            zIndex: 1000,
                            marginTop: '4px',
                            boxShadow: '0 4px 12px rgba(0,0,0,0.5)'
                        }}>
                            {menuItems.map((item, idx) => (
                                <div
                                    key={idx}
                                    onClick={item.action}
                                    style={{
                                        padding: '8px 12px',
                                        borderBottom: idx < menuItems.length - 1 ? '1px solid var(--border)' : 'none',
                                        cursor: 'pointer',
                                        display: 'flex',
                                        alignItems: 'center',
                                        gap: '8px',
                                        fontSize: '9px',
                                        color: activePanel === item.label?.split(' ')[0] ? 'var(--green)' : 'var(--neutral)',
                                        transition: 'all 0.2s',
                                        background: activePanel === item.label?.split(' ')[0] ? 'rgba(127,255,110,0.1)' : 'transparent'
                                    }}
                                    onMouseEnter={(e) => e.target.style.background = 'rgba(59,130,246,0.15)'}
                                    onMouseLeave={(e) => e.target.style.background = activePanel === item.label?.split(' ')[0] ? 'rgba(127,255,110,0.1)' : 'transparent'}
                                >
                                    <span style={{ fontSize: '11px' }}>{item.icon}</span>
                                    <span style={{ letterSpacing: '1px', flex: 1 }}>{item.label}</span>
                                </div>
                            ))}
                        </div>
                    )}
                </div>

                {/* Search Box */}
                <input
                    type="text"
                    placeholder="Search threats, IPs, PIDs..."
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                    style={{
                        padding: '5px 10px',
                        fontSize: '9px',
                        background: 'var(--bg-elevated)',
                        border: '1px solid var(--border)',
                        borderRadius: '3px',
                        color: 'var(--neutral)',
                        width: '200px',
                        outline: 'none'
                    }}
                    title="Search across all scans"
                />

                {/* Active Panel Indicator */}
                <span style={{
                    fontSize: '8px',
                    color: 'var(--dim)',
                    background: 'var(--bg-elevated)',
                    padding: '3px 8px',
                    borderRadius: '2px',
                    border: '1px solid var(--border)',
                    letterSpacing: '1px'
                }}>
                    VIEW: {activePanel}
                </span>
            </div>

            <div className="header-right">
                <div className="header-item">
                    <span className="label">THREAT</span>
                    <div className="threat-index">
                        <span className="value" style={{ color: threatIndex > 7 ? '#ff2244' : threatIndex > 4 ? '#ff8800' : '#7fff6e', fontSize: '14px', fontWeight: 700 }}>
                            {threatIndex}/10
                        </span>
                        <div className="threat-bar">
                            {Array.from({ length: 10 }, (_, i) => (
                                <div key={i} className={`threat-segment ${i < threatIndex
                                    ? i < 4 ? 'active-low' : i < 7 ? 'active-med' : 'active-high'
                                    : ''
                                    }`} />
                            ))}
                        </div>
                    </div>
                </div>

                <div className="header-item">
                    <span className="label">AGENTS</span>
                    <span className="value" style={{ color: agentsOnline === 5 ? 'var(--green)' : 'var(--orange)' }}>{agentsOnline}/{(agents || []).length}</span>
                </div>

                <div className="header-item">
                    <span className="label">ALERTS</span>
                    <span className="value" style={{ color: criticalCount > 0 ? '#ff2244' : '#8899bb' }}>
                        {criticalCount > 0 && <span className="pulse-dot red"></span>}
                        {alerts?.length || 0}
                    </span>
                </div>

                <div className="header-item">
                    <span className="label">CPU</span>
                    <span className="value" style={{ color: metrics?.cpu_usage > 80 ? 'var(--red)' : metrics?.cpu_usage > 50 ? 'var(--orange)' : 'var(--green)' }}>
                        {metrics?.cpu_usage?.toFixed(1) || '0'}%
                    </span>
                </div>

                <div className="header-item">
                    <span className="label">MEM</span>
                    <span className="value" style={{ color: metrics?.memory_usage > 80 ? 'var(--red)' : metrics?.memory_usage > 50 ? 'var(--orange)' : 'var(--green)' }}>
                        {metrics?.memory_usage?.toFixed(1) || '0'}%
                    </span>
                </div>

                <div className="header-item">
                    <span className="value" style={{ fontSize: '11px', color: '#8899bb', letterSpacing: '1px' }}>
                        {time.toLocaleTimeString('en-GB', { hour12: false })}
                    </span>
                </div>

                <button className="btn" onClick={() => setShowPentestModal(true)} style={{ fontSize: '9px', padding: '5px 10px', borderColor: 'var(--red)', color: 'var(--red)' }} title="Open Pentest Toolkit">
                    ⚔️ PENTEST
                </button>
                <button className="btn" onClick={() => setShowWipeXModal(true)} style={{ fontSize: '9px', padding: '5px 10px', borderColor: 'var(--green)', color: 'var(--green)' }} title="Open WipeX Data Destruction">
                    🧹 WIPEX
                </button>
                <button className="btn" onClick={startDemo} style={{ fontSize: '9px', padding: '5px 10px', borderColor: 'var(--orange)', color: 'var(--orange)' }} title="Run demo attack sequence">
                    ▶ DEMO
                </button>
            </div>

            {/* WipeX Modal */}
            {showWipeXModal && <WipeXModal onClose={() => setShowWipeXModal(false)} />}

            {/* Pentesting Toolkit Modal */}
            {showPentestModal && (
                <div style={{
                    position: 'fixed',
                    top: 0,
                    left: 0,
                    right: 0,
                    bottom: 0,
                    background: 'rgba(0,0,0,0.85)',
                    zIndex: 2000,
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'center',
                    backdropFilter: 'blur(2px)'
                }} onClick={() => setShowPentestModal(false)}>
                    <div style={{
                        background: 'var(--bg-deep)',
                        border: '2px solid var(--red)',
                        borderRadius: '4px',
                        padding: '16px',
                        maxWidth: '900px',
                        maxHeight: '85vh',
                        overflow: 'auto',
                        boxShadow: '0 0 20px rgba(255,34,68,0.4)',
                        position: 'relative'
                    }} onClick={(e) => e.stopPropagation()}>
                        <div style={{
                            display: 'flex',
                            justifyContent: 'space-between',
                            alignItems: 'center',
                            marginBottom: '16px',
                            paddingBottom: '12px',
                            borderBottom: '1px solid var(--border)'
                        }}>
                            <h2 style={{ margin: 0, color: 'var(--red)', fontSize: '14px', letterSpacing: '2px' }}>⚔️ PENTESTING TOOLKIT</h2>
                            <button
                                onClick={() => setShowPentestModal(false)}
                                style={{
                                    background: 'var(--red)',
                                    color: '#000',
                                    border: 'none',
                                    padding: '4px 12px',
                                    borderRadius: '2px',
                                    cursor: 'pointer',
                                    fontWeight: 'bold',
                                    fontSize: '12px'
                                }}
                            >
                                ✕ CLOSE
                            </button>
                        </div>
                        <PentestToolbox />
                    </div>
                </div>
            )}
        </div>
    );
}
