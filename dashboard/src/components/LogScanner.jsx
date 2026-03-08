import { useEffect, useRef, useState } from 'react';

const levelColor = (level) => {
    if (level === 'ERROR' || level === 'CRITICAL') return 'var(--red)';
    if (level === 'WARNING') return 'var(--orange)';
    return 'var(--dim)';
};

const sourceTag = (src) => {
    if (src === 'Security') return { color: '#ff4444', icon: '🔐' };
    if (src === 'Application') return { color: '#4488ff', icon: '📦' };
    return { color: 'var(--green)', icon: '⚙️' };
};

export default function LogScanner({ data }) {
    const bodyRef = useRef(null);
    const [filter, setFilter] = useState('ALL');

    useEffect(() => {
        if (bodyRef.current) {
            bodyRef.current.scrollTop = bodyRef.current.scrollHeight;
        }
    }, [data]);

    const entries = data?.entries || [];
    const stats = data?.stats || {};
    const filtered = filter === 'ALL' ? entries : entries.filter(e => e.logSource === filter || e.level === filter);

    return (
        <div className="panel panel-logs">
            <div className="panel-header">
                <span className="panel-label">
                    <span className="icon">📋</span>
                    H.A.W.K // <span className="accent">EVENT LOGS</span>
                </span>
                <div style={{ display: 'flex', gap: '4px', alignItems: 'center' }}>
                    {stats.errors > 0 && <span className="badge badge-critical" style={{ fontSize: '8px' }}>{stats.errors} ERR</span>}
                    {stats.warnings > 0 && <span className="badge badge-warning" style={{ fontSize: '8px' }}>{stats.warnings} WARN</span>}
                    <span className="badge badge-info">{entries.length} ENTRIES</span>
                </div>
            </div>
            {/* Source filter tabs */}
            <div style={{ display: 'flex', gap: '2px', padding: '2px 6px', background: 'rgba(0,0,0,0.2)', borderBottom: '1px solid var(--border)', fontSize: '8px', letterSpacing: '1px' }}>
                {['ALL', 'System', 'Security', 'Application', 'ERROR', 'WARNING'].map(f => (
                    <button key={f} onClick={() => setFilter(f)} style={{
                        background: filter === f ? 'var(--green)' : 'transparent',
                        color: filter === f ? 'var(--bg-dark)' : 'var(--dim)',
                        border: 'none', padding: '2px 6px', cursor: 'pointer', fontSize: '8px',
                        fontFamily: 'inherit', textTransform: 'uppercase', letterSpacing: '0.5px'
                    }}>{f}</button>
                ))}
            </div>
            <div className="panel-body" ref={bodyRef}>
                {entries.length === 0 ? (
                    <div style={{ color: 'var(--dim)', textAlign: 'center', paddingTop: '20px' }}>
                        <span style={{ color: 'var(--green)' }}>Reading event logs...</span>
                    </div>
                ) : (
                    filtered.slice(0, 50).map((e, i) => {
                        const level = e.level || e.type || 'INFO';
                        const src = sourceTag(e.logSource || e.source);
                        const ts = e.timestamp || e.time || '';
                        const timeStr = ts ? ts.substring(11, 19) || ts.substring(0, 12) : '--';
                        return (
                            <div key={i} className="log-entry" style={{ borderLeft: `2px solid ${levelColor(level)}`, paddingLeft: '4px' }}>
                                <span className="log-time">{timeStr}</span>
                                <span style={{ color: src.color, fontSize: '8px', minWidth: '50px', display: 'inline-block' }}>
                                    {src.icon} {e.logSource || e.source || 'SYS'}
                                </span>
                                {e.eventId && <span style={{ color: 'var(--blue)', fontSize: '8px', marginRight: '4px' }}>#{e.eventId}</span>}
                                <span className="log-agent" style={{ color: levelColor(level) }}>
                                    {level}
                                </span>
                                <span className="log-msg green" style={{ color: levelColor(level) === 'var(--dim)' ? 'var(--green)' : levelColor(level) }}>
                                    {e.message?.substring(0, 150) || ''}
                                </span>
                            </div>
                        );
                    })
                )}
            </div>
        </div>
    );
}
