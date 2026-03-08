import { useState, useEffect } from 'react';

const API = 'http://localhost:3001';

export default function EventsMonitor() {
    const [events, setEvents] = useState([]);
    const [filter, setFilter] = useState('ALL');
    const [autoScroll, setAutoScroll] = useState(true);

    useEffect(() => {
        // Initial load - get all logged events
        fetch(`${API}/api/logs/events?limit=200`)
            .then(r => r.json())
            .then(data => setEvents(data || []))
            .catch(err => {
                console.error('Failed to load audit trail:', err);
                setEvents([]); // Fallback to empty
            });

        // WebSocket for real-time updates
        let ws = null;
        try {
            ws = new WebSocket('ws://localhost:3001');
            
            ws.onmessage = (event) => {
                try {
                    const data = JSON.parse(event.data);
                    
                    // Listen for logged events
                    if (data.type === 'event_logged' || data.type === 'decision_logged') {
                        setEvents(prev => [data.data, ...prev.slice(0, 199)]);
                    }
                    
                    if (data.type === 'threat_detected') {
                        setEvents(prev => [{
                            id: Date.now(),
                            timestamp: new Date().toISOString(),
                            type: 'THREAT',
                            description: data.data?.description || 'Threat detected',
                            severity: data.data?.severity || 'HIGH'
                        }, ...prev.slice(0, 199)]);
                    }
                } catch (e) {
                    console.error('WebSocket message error:', e);
                }
            };
            
            ws.onerror = (err) => {
                console.error('WebSocket error:', err);
            };
        } catch (e) {
            console.error('WebSocket connection failed:', e);
        }

        // Refresh every 3 seconds
        const interval = setInterval(() => {
            fetch(`${API}/api/logs/events?limit=200`)
                .then(r => r.json())
                .then(data => setEvents(data || []))
                .catch(err => console.error('Refresh error:', err));
        }, 3000);

        return () => {
            if (ws) ws.close();
            clearInterval(interval);
        };
    }, []);

    const getEventIcon = (type) => {
        const icons = {
            'AI_DECISION': '🤖',
            'TOOL_EXECUTION': '⚙️',
            'THREAT': '🔴',
            'INCIDENT': '💥',
            'ALERT': '🟠',
            'INFO': 'ℹ️',
            'EVENT': '●',
            'scan_network': '🌐',
            'scan_processes': '📊',
            'threat_detected': '⚠️',
            'metrics': '📈'
        };
        return icons[type] || '●';
    };

    const getSeverityColor = (severity) => {
        const colors = {
            'CRITICAL': '#ff2244',
            'HIGH': '#ff5555',
            'MEDIUM': '#ff8800',
            'LOW': '#ffaa00',
            'INFO': '#00ff00'
        };
        return colors[severity] || '#888';
    };

    const filterContent = () => {
        if (filter === 'ALL') {
            return events;
        } else if (filter === 'DECISIONS') {
            return events.filter(e => e.type === 'AI_DECISION');
        } else if (filter === 'TOOLS') {
            return events.filter(e => e.type === 'TOOL_EXECUTION');
        } else if (filter === 'THREATS') {
            return events.filter(e => e.type === 'THREAT' || e.severity === 'CRITICAL' || e.severity === 'HIGH');
        }
        return events;
    };

    const filtered = filterContent();

    const formatTime = (timestamp) => {
        try {
            return new Date(timestamp).toLocaleTimeString('en-US', { 
                hour12: false, 
                hour: '2-digit', 
                minute: '2-digit', 
                second: '2-digit' 
            });
        } catch (e) {
            return 'N/A';
        }
    };

    return (
        <div style={styles.container}>
            {/* Header */}
            <div style={styles.header}>
                <div>
                    <span style={styles.title}>📡 EVENTS & ACTIVITY MONITOR</span>
                    <span style={styles.count}>
                        {events.length} events • {alerts.length} alerts • {incidents.length} incidents
                    </span>
                </div>
                <div style={styles.controls}>
                    <label style={styles.toggleLabel}>
                        <input 
                            type="checkbox" 
                            checked={autoScroll} 
                            onChange={(e) => setAutoScroll(e.target.checked)}
                        />
                        Auto-scroll
                    </label>
                </div>
            </div>

            {/* Filter Tabs */}
            <div style={styles.filterTabs}>
                {['ALL', 'DECISIONS', 'TOOLS', 'THREATS'].map(f => (
                    <button
                        key={f}
                        style={{
                            ...styles.filterTab,
                            ...(filter === f ? styles.filterTabActive : {})
                        }}
                        onClick={() => setFilter(f)}
                    >
                        {f}
                    </button>
                ))}
            </div>

            {/* Events List */}
            <div style={styles.eventsList} id="events-list">
                {filtered.length === 0 ? (
                    <div style={styles.emptyState}>
                        <div style={{ fontSize: '14px', marginBottom: '8px' }}>No events</div>
                        <div style={{ fontSize: '11px', color: 'var(--dim)' }}>
                            Waiting for system activity...
                        </div>
                    </div>
                ) : (
                    filtered.map((item, idx) => (
                        <div 
                            key={`${item.id || idx}`} 
                            style={{
                                ...styles.eventItem,
                                borderLeftColor: getSeverityColor(item.severity || 'INFO')
                            }}
                        >
                            {/* Time */}
                            <div style={styles.eventTime}>
                                {formatTime(item.timestamp)}
                            </div>

                            {/* Icon & Type */}
                            <div style={styles.eventIcon}>
                                {getEventIcon(item.type || item.category)}
                            </div>

                            {/* Content */}
                            <div style={styles.eventContent}>
                                <div style={styles.eventType}>
                                    {item.type}
                                    {item.agent && (
                                        <span style={styles.agentBadge}>{item.agent}</span>
                                    )}
                                    {item.severity && (
                                        <span style={{
                                            ...styles.eventSeverity,
                                            color: getSeverityColor(item.severity)
                                        }}>
                                            {item.severity}
                                        </span>
                                    )}
                                </div>
                                
                                <div style={styles.eventDescription}>
                                    {item.type === 'AI_DECISION' 
                                        ? `Decision: ${item.decision}`
                                        : item.type === 'TOOL_EXECUTION'
                                        ? `Tool: ${item.toolName || item.toolId} - ${item.status}`
                                        : item.description || 
                                          item.message || 
                                          'System event'
                                    }
                                </div>

                                {/* Details */}
                                {(item.reasoning || item.category || item.params) && (
                                    <div style={styles.eventDetails}>
                                        {item.reasoning && <span title={item.reasoning}>💭 {item.reasoning.substring(0, 50)}...</span>}
                                        {item.category && <span>📁 {item.category}</span>}
                                        {item.confidence && <span>🎯 {Math.round(item.confidence * 100)}%</span>}
                                    </div>
                                )}
                            </div>

                            {/* Status Badge */}
                            {item.status && (
                                <div style={{
                                    ...styles.statusBadge,
                                    background: item.status === 'SUCCESS' ? 'rgba(127, 255, 110, 0.1)' : 
                                               item.status === 'ERROR' ? 'rgba(255, 34, 68, 0.1)' : 
                                               'rgba(255, 136, 0, 0.1)'
                                }}>
                                    {item.status === 'SUCCESS' ? '✓' : item.status === 'ERROR' ? '✗' : '●'}
                                </div>
                            )}
                        </div>
                    ))
                )}
            </div>

            {/* Stats Footer */}
            <div style={styles.footer}>
                <div style={styles.stat}>
                    <span style={{ color: 'var(--green)' }}>🤖 {events.filter(e => e.type === 'AI_DECISION').length}</span>
                </div>
                <div style={styles.stat}>
                    <span style={{ color: 'var(--orange)' }}>⚙️ {events.filter(e => e.type === 'TOOL_EXECUTION').length}</span>
                </div>
                <div style={styles.stat}>
                    <span style={{ color: 'var(--red)' }}>⚠️ {events.filter(e => e.severity === 'CRITICAL' || e.severity === 'HIGH').length}</span>
                </div>
            </div>
        </div>
    );
}

const styles = {
    container: {
        display: 'flex',
        flexDirection: 'column',
        height: '100%',
        background: 'var(--bg-panel)',
        border: '1px solid var(--border)',
        borderRadius: '3px'
    },
    header: {
        display: 'flex',
        justifyContent: 'space-between',
        alignItems: 'center',
        padding: '12px',
        borderBottom: '1px solid var(--border)',
        background: 'var(--bg-deep)'
    },
    title: {
        fontSize: '12px',
        fontWeight: 'bold',
        display: 'block',
        marginBottom: '4px'
    },
    count: {
        fontSize: '9px',
        color: 'var(--dim)'
    },
    controls: {
        display: 'flex',
        gap: '8px'
    },
    toggleLabel: {
        fontSize: '10px',
        display: 'flex',
        alignItems: 'center',
        gap: '4px',
        cursor: 'pointer'
    },
    filterTabs: {
        display: 'flex',
        gap: '2px',
        padding: '8px 12px',
        borderBottom: '1px solid var(--border)',
        background: 'var(--bg-deep)'
    },
    filterTab: {
        flex: 1,
        padding: '6px 8px',
        fontSize: '9px',
        fontWeight: 'bold',
        border: '1px solid var(--border)',
        background: 'transparent',
        color: 'var(--dim)',
        cursor: 'pointer',
        borderRadius: '2px',
        transition: 'all 0.2s'
    },
    filterTabActive: {
        background: 'var(--red)',
        borderColor: 'var(--red)',
        color: 'white'
    },
    eventsList: {
        flex: 1,
        overflowY: 'auto',
        fontSize: '10px',
        fontFamily: 'monospace'
    },
    eventItem: {
        display: 'grid',
        gridTemplateColumns: '65px 20px 1fr 50px',
        gap: '8px',
        padding: '8px 12px',
        borderLeft: '3px solid',
        borderBottom: '1px solid var(--border)',
        alignItems: 'start',
        transition: 'background 0.2s'
    },
    eventTime: {
        fontSize: '9px',
        color: 'var(--dim)',
        fontWeight: 'bold',
        whiteSpace: 'nowrap'
    },
    eventIcon: {
        fontSize: '14px',
        textAlign: 'center'
    },
    eventContent: {
        display: 'flex',
        flexDirection: 'column',
        gap: '2px'
    },
    eventType: {
        fontSize: '10px',
        fontWeight: 'bold',
        display: 'flex',
        gap: '8px',
        alignItems: 'center'
    },
    eventSeverity: {
        fontSize: '8px',
        fontWeight: 'bold',
        padding: '1px 4px',
        borderRadius: '2px',
        background: 'rgba(255, 255, 255, 0.1)'
    },
    agentBadge: {
        fontSize: '8px',
        padding: '1px 6px',
        borderRadius: '2px',
        background: 'rgba(139, 92, 246, 0.2)',
        color: '#8b5cf6',
        marginLeft: '6px'
    },
    eventDescription: {
        fontSize: '9px',
        color: 'var(--text)',
        lineHeight: '1.3',
        whiteSpace: 'pre-wrap',
        wordBreak: 'break-word'
    },
    eventDetails: {
        fontSize: '8px',
        color: 'var(--dim)',
        display: 'flex',
        gap: '8px',
        marginTop: '4px'
    },
    statusBadge: {
        padding: '4px 6px',
        borderRadius: '2px',
        fontSize: '9px',
        textAlign: 'center',
        fontWeight: 'bold'
    },
    emptyState: {
        display: 'flex',
        flexDirection: 'column',
        justifyContent: 'center',
        alignItems: 'center',
        height: '100%',
        color: 'var(--dim)',
        textAlign: 'center'
    },
    footer: {
        display: 'flex',
        gap: '12px',
        padding: '8px 12px',
        borderTop: '1px solid var(--border)',
        background: 'var(--bg-deep)',
        fontSize: '9px'
    },
    stat: {
        display: 'flex',
        alignItems: 'center'
    }
};
