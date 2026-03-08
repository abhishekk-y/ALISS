export default function ThreatIntel({ ctiData }) {
    const feed = ctiData || [];

    const severityColor = (sev) => {
        switch (sev) {
            case 'CRITICAL': return '#ff2244';
            case 'HIGH': return '#ff8800';
            case 'MEDIUM': return '#6eb5ff';
            case 'LOW': return '#7fff6e';
            default: return '#8899bb';
        }
    };

    const typeIcon = (type) => {
        switch (type) {
            case 'IP': return '🌐';
            case 'CIDR': return '📡';
            case 'FILE': return '📁';
            case 'CVE': return '🔓';
            case 'PATTERN': return '🔍';
            case 'DOMAIN': return '🔗';
            case 'HASH': return '#️⃣';
            case 'PORT': return '🚪';
            case 'LIVE_NET': return '⚡';
            case 'LIVE_PROC': return '💀';
            default: return '●';
        }
    };

    return (
        <div className="panel panel-cti">
            <div className="panel-header">
                <span className="panel-label">
                    <span className="icon">🛡️</span>
                    AEGIS-X // <span className="accent" style={{ color: '#cc6eff' }}>CTI THREAT FEED</span>
                </span>
                <span className="badge badge-info">{feed.length} IOCs</span>
            </div>
            <div className="panel-body" style={{ padding: '4px' }}>
                <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '10px' }}>
                    <thead>
                        <tr style={{ color: 'var(--dim)', fontSize: '8px', letterSpacing: '1px', textTransform: 'uppercase' }}>
                            <th style={{ textAlign: 'left', padding: '3px 2px', borderBottom: '1px solid var(--border)' }}>TYPE</th>
                            <th style={{ textAlign: 'left', padding: '3px 2px', borderBottom: '1px solid var(--border)' }}>IOC</th>
                            <th style={{ textAlign: 'left', padding: '3px 2px', borderBottom: '1px solid var(--border)' }}>THREAT</th>
                            <th style={{ textAlign: 'center', padding: '3px 2px', borderBottom: '1px solid var(--border)' }}>SEV</th>
                            <th style={{ textAlign: 'right', padding: '3px 2px', borderBottom: '1px solid var(--border)' }}>SOURCE</th>
                        </tr>
                    </thead>
                    <tbody>
                        {feed.map((entry, i) => (
                            <tr key={i} style={{ borderBottom: '1px solid rgba(26,34,53,0.4)' }}>
                                <td style={{ padding: '3px 2px', color: 'var(--blue)' }}>{typeIcon(entry.type)}</td>
                                <td style={{ padding: '3px 2px', color: 'var(--green)', fontSize: '9px', maxWidth: '120px', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                                    {entry.ioc}
                                </td>
                                <td style={{ padding: '3px 2px', color: 'var(--text)', fontSize: '9px', maxWidth: '150px', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                                    {entry.threat}
                                </td>
                                <td style={{ padding: '3px 2px', textAlign: 'center' }}>
                                    <span style={{
                                        color: severityColor(entry.severity),
                                        fontSize: '8px',
                                        fontWeight: 700,
                                        letterSpacing: '0.5px'
                                    }}>
                                        {entry.active && <span className="pulse-dot" style={{ background: severityColor(entry.severity), boxShadow: `0 0 4px ${severityColor(entry.severity)}`, width: '3px', height: '3px', display: 'inline-block', marginRight: '3px' }}></span>}
                                        {entry.severity}
                                    </span>
                                </td>
                                <td style={{ padding: '3px 2px', textAlign: 'right', color: 'var(--dim)', fontSize: '8px' }}>
                                    {entry.source}
                                </td>
                            </tr>
                        ))}
                    </tbody>
                </table>
            </div>
        </div>
    );
}
