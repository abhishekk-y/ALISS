export default function StatsBar({ events, alerts, agents, metrics, physicalStatus }) {
    const totalEvents = events?.length || 0;
    const criticalAlerts = (alerts || []).filter(a => a.severity === 'critical').length;
    const warningAlerts = (alerts || []).filter(a => a.severity === 'warning').length;
    const totalAgents = (agents || []).length;
    const agentsOnline = (agents || []).filter(a => a.status !== 'OFFLINE').length;
    const cpuPercent = metrics?.cpu?.percent ?? metrics?.cpu_usage ?? 0;
    const memPercent = metrics?.memory?.percent ?? metrics?.memory_usage ?? 0;
    const diskPercent = metrics?.disk?.percent ?? 0;
    const diskUsed = metrics?.disk?.used || '—';
    const diskTotal = metrics?.disk?.total || '—';
    const isLockdown = physicalStatus?.gates === 'LOCKED';
    const uptime = metrics?.system?.uptime || '—';

    return (
        <div className="stats-bar">
            <div className="stat-box">
                <div className="stat-value" style={{ color: '#6eb5ff' }}>{totalEvents}</div>
                <div className="stat-label">EVENTS</div>
            </div>
            <div className="stat-box">
                <div className="stat-value" style={{ color: criticalAlerts > 0 ? '#ff2244' : '#7fff6e' }}>
                    {criticalAlerts}
                </div>
                <div className="stat-label">CRITICAL</div>
            </div>
            <div className="stat-box">
                <div className="stat-value" style={{ color: warningAlerts > 0 ? '#ff8800' : '#8899bb' }}>
                    {warningAlerts}
                </div>
                <div className="stat-label">WARNINGS</div>
            </div>
            <div className="stat-box">
                <div className="stat-value" style={{ color: agentsOnline === totalAgents ? '#cc6eff' : '#ff8800' }}>{agentsOnline}/{totalAgents}</div>
                <div className="stat-label">AGENTS</div>
            </div>
            <div className="stat-box" style={{ minWidth: '70px' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '6px', justifyContent: 'center' }}>
                    <div className="stat-value" style={{
                        color: cpuPercent > 80 ? '#ff2244' : cpuPercent > 50 ? '#ff8800' : '#7fff6e',
                        fontSize: '16px'
                    }}>
                        {typeof cpuPercent === 'number' ? cpuPercent.toFixed(1) : cpuPercent}%
                    </div>
                </div>
                <div style={{ height: '3px', background: 'var(--border)', borderRadius: '2px', marginTop: '3px' }}>
                    <div style={{
                        height: '100%', borderRadius: '2px', transition: 'width 0.5s',
                        width: `${Math.min(cpuPercent, 100)}%`,
                        background: cpuPercent > 80 ? '#ff2244' : cpuPercent > 50 ? '#ff8800' : '#7fff6e'
                    }} />
                </div>
                <div className="stat-label">CPU</div>
            </div>
            <div className="stat-box" style={{ minWidth: '70px' }}>
                <div className="stat-value" style={{
                    color: memPercent > 85 ? '#ff2244' : memPercent > 60 ? '#ff8800' : '#6eb5ff',
                    fontSize: '16px'
                }}>
                    {typeof memPercent === 'number' ? memPercent.toFixed(1) : memPercent}%
                </div>
                <div style={{ height: '3px', background: 'var(--border)', borderRadius: '2px', marginTop: '3px' }}>
                    <div style={{
                        height: '100%', borderRadius: '2px', transition: 'width 0.5s',
                        width: `${Math.min(memPercent, 100)}%`,
                        background: memPercent > 85 ? '#ff2244' : memPercent > 60 ? '#ff8800' : '#6eb5ff'
                    }} />
                </div>
                <div className="stat-label">RAM</div>
            </div>
            <div className="stat-box" style={{ minWidth: '80px' }}>
                <div className="stat-value" style={{
                    color: diskPercent > 90 ? '#ff2244' : diskPercent > 70 ? '#ff8800' : '#cc6eff',
                    fontSize: '14px'
                }}>
                    {diskUsed}/{diskTotal}
                </div>
                <div style={{ height: '3px', background: 'var(--border)', borderRadius: '2px', marginTop: '3px' }}>
                    <div style={{
                        height: '100%', borderRadius: '2px', transition: 'width 0.5s',
                        width: `${Math.min(diskPercent, 100)}%`,
                        background: diskPercent > 90 ? '#ff2244' : diskPercent > 70 ? '#ff8800' : '#cc6eff'
                    }} />
                </div>
                <div className="stat-label">DISK</div>
            </div>
            <div className="stat-box">
                <div className="stat-value" style={{ color: isLockdown ? '#ff2244' : '#7fff6e', fontSize: '14px' }}>
                    {isLockdown ? '🔒 LOCKED' : '✓ OPEN'}
                </div>
                <div className="stat-label">GATES</div>
            </div>
            <div className="stat-box">
                <div className="stat-value" style={{ color: '#8899bb', fontSize: '12px' }}>
                    {uptime}
                </div>
                <div className="stat-label">UPTIME</div>
            </div>
        </div>
    );
}
