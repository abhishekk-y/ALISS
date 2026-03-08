import { useState, useEffect, useRef, useCallback } from 'react';

const WS_URL = 'ws://localhost:3001';

export function useWebSocket() {
    const [connected, setConnected] = useState(false);
    const [events, setEvents] = useState([]);
    const [alerts, setAlerts] = useState([]);
    const [agents, setAgents] = useState([]);
    const [incidents, setIncidents] = useState([]);
    const [networkData, setNetworkData] = useState(null);
    const [processData, setProcessData] = useState(null);
    const [logData, setLogData] = useState(null);
    const [investigation, setInvestigation] = useState(null);
    const [actions, setActions] = useState(null);
    const [incidentReport, setIncidentReport] = useState(null);
    const [metrics, setMetrics] = useState(null);
    const [ctiData, setCtiData] = useState([]);
    const [physicalStatus, setPhysicalStatus] = useState(null);
    const [aegisXStatus, setAegisXStatus] = useState(null);
    const [realThreats, setRealThreats] = useState([]);
    const [threatAssessment, setThreatAssessment] = useState(null);

    const wsRef = useRef(null);
    const reconnectRef = useRef(null);

    const connect = useCallback(() => {
        try {
            const ws = new WebSocket(WS_URL);
            wsRef.current = ws;

            ws.onopen = () => {
                setConnected(true);
                console.log('[WS] Connected to ALISS backend');
            };

            ws.onmessage = (event) => {
                try {
                    const msg = JSON.parse(event.data);

                    switch (msg.type) {
                        case 'init':
                            setEvents(msg.data.events || []);
                            setAlerts(msg.data.alerts || []);
                            setAgents(msg.data.agents || []);
                            setIncidents(msg.data.incidents || []);
                            if (msg.data.cti) setCtiData(msg.data.cti);
                            if (msg.data.physical) setPhysicalStatus(msg.data.physical);
                            if (msg.data.metrics) setMetrics(msg.data.metrics);
                            break;

                        case 'event':
                            setEvents(prev => [msg.data, ...prev].slice(0, 200));
                            if (msg.data.severity === 'critical' || msg.data.severity === 'warning') {
                                setAlerts(prev => [{
                                    severity: msg.data.severity,
                                    message: msg.data.message,
                                    timestamp: msg.data.timestamp
                                }, ...prev].slice(0, 100));
                            }
                            break;

                        case 'events': if (msg.data?.length > 0) setEvents(msg.data); break;
                        case 'alerts': if (msg.data?.length > 0) setAlerts(msg.data); break;

                        case 'agent_status':
                            setAgents(prev => {
                                const updated = [...prev];
                                const idx = updated.findIndex(a => a.agent_name === msg.data.agent_name);
                                if (idx >= 0) updated[idx] = { ...updated[idx], ...msg.data };
                                else updated.push(msg.data);
                                return updated;
                            });
                            break;

                        case 'agent_statuses': if (msg.data?.length > 0) setAgents(msg.data); break;
                        case 'scan_network':
                            if (msg.data && (msg.data.count > 0 || msg.data.devices?.length > 0)) setNetworkData(msg.data);
                            break;
                        case 'scan_processes':
                            if (msg.data && (msg.data.count > 0 || msg.data.processes?.length > 0)) setProcessData(msg.data);
                            break;
                        case 'scan_logs':
                            if (msg.data && (msg.data.count > 0 || msg.data.entries?.length > 0)) setLogData(msg.data);
                            break;
                        case 'metrics': if (msg.data && msg.data.cpu) setMetrics(msg.data); break;

                        case 'threat_detected':
                            setAlerts(prev => [{
                                severity: 'critical',
                                message: `🔴 THREAT: ${msg.data.reason}`,
                                timestamp: msg.data.timestamp
                            }, ...prev].slice(0, 100));
                            break;

                        case 'investigation': setInvestigation(msg.data); break;
                        case 'actions': setActions(msg.data); break;
                        case 'incident_report': setIncidentReport(msg.data); break;

                        case 'cti_feed': setCtiData(msg.data || []); break;
                        case 'cti_correlations':
                            if (msg.data?.length > 0) {
                                setAlerts(prev => [
                                    ...msg.data.map(c => ({
                                        severity: c.severity === 'CRITICAL' ? 'critical' : 'warning',
                                        message: `👁️ [AEGIS-X] CTI: ${c.message}`,
                                        timestamp: new Date().toISOString()
                                    })),
                                    ...prev
                                ].slice(0, 100));
                            }
                            break;

                        case 'physical_status': setPhysicalStatus(msg.data); break;
                        case 'physical_lockdown': setPhysicalStatus(msg.data?.physical); break;
                        case 'aegisx_status': setAegisXStatus(msg.data); break;
                        case 'real_threats': setRealThreats(msg.data || []); break;
                        case 'threat_assessment': setThreatAssessment(msg.data); break;

                        default: break;
                    }
                } catch (e) {
                    console.error('[WS] Parse error:', e);
                }
            };

            ws.onclose = () => {
                setConnected(false);
                console.log('[WS] Disconnected. Reconnecting in 2s...');
                reconnectRef.current = setTimeout(connect, 2000);
            };

            ws.onerror = () => {
                ws.close();
            };
        } catch (e) {
            console.error('[WS] Connection error:', e);
            reconnectRef.current = setTimeout(connect, 2000);
        }
    }, []);

    const sendMessage = useCallback((type, data) => {
        if (wsRef.current && wsRef.current.readyState === WebSocket.OPEN) {
            wsRef.current.send(JSON.stringify({ type, data }));
        }
    }, []);

    useEffect(() => {
        connect();
        return () => {
            if (wsRef.current) wsRef.current.close();
            if (reconnectRef.current) clearTimeout(reconnectRef.current);
        };
    }, [connect]);

    return {
        connected,
        events,
        alerts,
        agents,
        incidents,
        networkData,
        processData,
        logData,
        investigation,
        actions,
        incidentReport,
        metrics,
        ctiData,
        physicalStatus,
        aegisXStatus,
        realThreats,
        threatAssessment,
        sendMessage
    };
}
