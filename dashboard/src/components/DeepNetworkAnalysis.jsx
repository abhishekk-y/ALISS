import { useMemo } from 'react';
import NetworkTopologyMap from './NetworkTopologyMap';
import AINetworkAnalysis from './AINetworkAnalysis';

export default function DeepNetworkAnalysis({ data }) {
    const devices = data?.devices || [];

    const analysis = useMemo(() => {
        const established = devices.filter(d => d.state === 'ESTABLISHED');
        const listening = devices.filter(d => d.state === 'LISTENING');
        const timeWait = devices.filter(d => d.state === 'TIME_WAIT');
        const closeWait = devices.filter(d => d.state === 'CLOSE_WAIT');
        const synSent = devices.filter(d => d.state === 'SYN_SENT');

        // Unique foreign IPs
        const foreignIPs = [...new Set(established.map(d => d.ip).filter(ip => ip && ip !== '0.0.0.0' && ip !== '*'))];

        // Port analysis
        const localPorts = devices.map(d => parseInt(d.local?.split(':').pop())).filter(p => !isNaN(p));
        const foreignPorts = established.map(d => parseInt(d.foreign?.split(':').pop())).filter(p => !isNaN(p));
        const knownPorts = {
            80: 'HTTP', 443: 'HTTPS', 22: 'SSH', 3389: 'RDP', 445: 'SMB',
            53: 'DNS', 3306: 'MySQL', 5432: 'PostgreSQL', 6379: 'Redis',
            8080: 'HTTP-ALT', 3001: 'ALISS-BACKEND', 5173: 'VITE-DEV',
            11434: 'OLLAMA', 4444: 'METERPRETER', 1433: 'MSSQL',
            25: 'SMTP', 110: 'POP3', 143: 'IMAP', 993: 'IMAPS',
            8443: 'HTTPS-ALT', 9090: 'PROMETHEUS', 27017: 'MONGODB'
        };

        // Risk assessment
        const riskyPorts = [4444, 1234, 5555, 6666, 31337, 12345, 65535];
        const riskyConnections = devices.filter(d => {
            const fPort = parseInt(d.foreign?.split(':').pop());
            return riskyPorts.includes(fPort);
        });

        // PID grouping
        const pidMap = {};
        for (const d of devices) {
            if (!pidMap[d.pid]) pidMap[d.pid] = [];
            pidMap[d.pid].push(d);
        }
        const topPIDs = Object.entries(pidMap).sort((a, b) => b[1].length - a[1].length).slice(0, 10);

        return { established, listening, timeWait, closeWait, synSent, foreignIPs, localPorts, foreignPorts, knownPorts, riskyConnections, topPIDs };
    }, [devices]);

    const StatCard = ({ label, value, color, sub }) => (
        <div style={{ background: 'var(--bg-panel)', border: '1px solid var(--border)', borderRadius: '3px', padding: '12px 16px', textAlign: 'center', flex: 1 }}>
            <div style={{ fontSize: '24px', fontWeight: 700, color }}>{value}</div>
            <div style={{ fontSize: '8px', color: 'var(--dim)', letterSpacing: '2px', textTransform: 'uppercase', marginTop: '4px' }}>{label}</div>
            {sub && <div style={{ fontSize: '9px', color: 'var(--neutral)', marginTop: '2px' }}>{sub}</div>}
        </div>
    );

    return (
        <div style={{ display: 'flex', height: '100%', gap: '1px', background: 'var(--border)' }}>
            {/* Main Content - Left Side */}
            <div style={{ flex: 1, overflow: 'auto', background: 'var(--bg-deep)' }}>
                <div style={{ color: 'var(--text)', padding: '12px' }}>
                    {/* Network Topology Map — real-time visualization */}
                    <NetworkTopologyMap data={data} />

                    {/* Header Stats */}
                    <div style={{ display: 'flex', gap: '8px', marginBottom: '16px' }}>
                        <StatCard label="TOTAL CONNECTIONS" value={devices.length} color="var(--blue)" />
                        <StatCard label="ESTABLISHED" value={analysis.established.length} color="var(--green)" />
                        <StatCard label="LISTENING" value={analysis.listening.length} color="var(--purple)" />
                        <StatCard label="TIME_WAIT" value={analysis.timeWait.length} color="var(--orange)" />
                        <StatCard label="CLOSE_WAIT" value={analysis.closeWait.length} color="var(--dim)" />
                        <StatCard label="RISKY" value={analysis.riskyConnections.length} color={analysis.riskyConnections.length > 0 ? 'var(--red)' : 'var(--green)'} />
                    </div>

                    {/* Two column layout */}
                    <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '12px' }}>
                        {/* Left: Foreign IPs */}
                        <div style={{ background: 'var(--bg-panel)', border: '1px solid var(--border)', borderRadius: '3px', padding: '12px' }}>
                            <div style={{ fontSize: '10px', fontWeight: 600, letterSpacing: '2px', color: 'var(--dim)', marginBottom: '8px' }}>FOREIGN IP ANALYSIS ({analysis.foreignIPs.length} UNIQUE)</div>
                            <div style={{ maxHeight: '200px', overflow: 'auto' }}>
                                {analysis.foreignIPs.map((ip, i) => (
                                    <div key={i} style={{ display: 'flex', justifyContent: 'space-between', padding: '3px 0', borderBottom: '1px solid rgba(22,31,46,0.5)', fontSize: '10px' }}>
                                        <span style={{ color: 'var(--green)' }}>{ip}</span>
                                        <span style={{ color: 'var(--dim)' }}>{analysis.established.filter(d => d.ip === ip).length} conns</span>
                                    </div>
                                ))}
                            </div>
                        </div>

                        {/* Right: Top PIDs */}
                        <div style={{ background: 'var(--bg-panel)', border: '1px solid var(--border)', borderRadius: '3px', padding: '12px' }}>
                            <div style={{ fontSize: '10px', fontWeight: 600, letterSpacing: '2px', color: 'var(--dim)', marginBottom: '8px' }}>TOP PROCESSES BY CONNECTIONS</div>
                            <div style={{ maxHeight: '200px', overflow: 'auto' }}>
                                {analysis.topPIDs.map(([pid, conns], i) => (
                                    <div key={i} style={{ display: 'flex', justifyContent: 'space-between', padding: '3px 0', borderBottom: '1px solid rgba(22,31,46,0.5)', fontSize: '10px' }}>
                                        <span style={{ color: 'var(--blue)' }}>PID {pid}</span>
                                        <div>
                                            <span style={{ color: 'var(--neutral)', marginRight: '8px' }}>{conns.length} conns</span>
                                            <span style={{ color: 'var(--dim)' }}>{conns[0]?.state}</span>
                                        </div>
                                    </div>
                                ))}
                            </div>
                        </div>
                    </div>

                    {/* Listening Ports */}
                    <div style={{ background: 'var(--bg-panel)', border: '1px solid var(--border)', borderRadius: '3px', padding: '12px', marginTop: '12px' }}>
                        <div style={{ fontSize: '10px', fontWeight: 600, letterSpacing: '2px', color: 'var(--dim)', marginBottom: '8px' }}>OPEN LISTENING PORTS</div>
                        <div style={{ display: 'flex', flexWrap: 'wrap', gap: '4px' }}>
                            {analysis.listening.map((d, i) => {
                                const port = parseInt(d.local?.split(':').pop());
                                const service = analysis.knownPorts[port] || 'UNKNOWN';
                                return (
                                    <span key={i} style={{
                                        background: 'var(--bg-elevated)', border: '1px solid var(--border)', borderRadius: '2px',
                                        padding: '3px 8px', fontSize: '9px', color: 'var(--purple)'
                                    }}>
                                        :{port} <span style={{ color: 'var(--dim)' }}>{service}</span>
                                    </span>
                                );
                            })}
                        </div>
                    </div>

                    {/* Full table */}
                    <div style={{ background: 'var(--bg-panel)', border: '1px solid var(--border)', borderRadius: '3px', padding: '12px', marginTop: '12px' }}>
                        <div style={{ fontSize: '10px', fontWeight: 600, letterSpacing: '2px', color: 'var(--dim)', marginBottom: '8px' }}>FULL CONNECTION TABLE — netstat -ano</div>
                        <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '10px' }}>
                            <thead style={{ position: 'sticky', top: 0, background: 'var(--bg-panel)' }}>
                                <tr style={{ fontSize: '9px', color: 'var(--dim)', letterSpacing: '1px' }}>
                                    <th style={{ textAlign: 'left', padding: '4px 6px', borderBottom: '1px solid var(--border)' }}>PROTO</th>
                                    <th style={{ textAlign: 'left', padding: '4px 6px', borderBottom: '1px solid var(--border)' }}>LOCAL ADDRESS</th>
                                    <th style={{ textAlign: 'left', padding: '4px 6px', borderBottom: '1px solid var(--border)' }}>FOREIGN ADDRESS</th>
                                    <th style={{ textAlign: 'left', padding: '4px 6px', borderBottom: '1px solid var(--border)' }}>STATE</th>
                                    <th style={{ textAlign: 'right', padding: '4px 6px', borderBottom: '1px solid var(--border)' }}>PID</th>
                                </tr>
                            </thead>
                            <tbody>
                                {devices.map((d, i) => {
                                    const isRisky = analysis.riskyConnections.includes(d);
                                    return (
                                        <tr key={i} style={{ borderBottom: '1px solid rgba(22,31,46,0.3)', background: isRisky ? 'rgba(244,63,94,0.08)' : i % 2 === 0 ? 'transparent' : 'rgba(255,255,255,0.01)' }}>
                                            <td style={{ padding: '3px 6px', color: 'var(--dim)' }}>{d.proto}</td>
                                            <td style={{ padding: '3px 6px', color: 'var(--neutral)' }}>{d.local}</td>
                                            <td style={{ padding: '3px 6px', color: isRisky ? 'var(--red)' : 'var(--green)' }}>{d.foreign}</td>
                                            <td style={{ padding: '3px 6px', color: d.state === 'ESTABLISHED' ? 'var(--blue)' : d.state === 'LISTENING' ? 'var(--purple)' : 'var(--dim)' }}>{d.state}</td>
                                            <td style={{ padding: '3px 6px', color: 'var(--purple)', textAlign: 'right' }}>{d.pid}</td>
                                        </tr>
                                    );
                                })}
                            </tbody>
                        </table>
                    </div>
                </div>
            </div>

            {/* AI Network Analysis - Right Side */}
            <div style={{ width: '320px', background: 'var(--bg-panel)', borderLeft: '1px solid var(--border)', overflow: 'auto' }}>
                <AINetworkAnalysis data={data} />
            </div>
        </div>
    );
}
