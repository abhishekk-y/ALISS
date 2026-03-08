import { useState, useEffect } from 'react';
import { AreaChart, Area, YAxis, ResponsiveContainer } from 'recharts';

export default function SystemMetrics({ metrics }) {
    const [history, setHistory] = useState({ cpu: [], mem: [] });

    useEffect(() => {
        if (metrics?.cpu) {
            setHistory(prev => ({
                cpu: [...prev.cpu.slice(-30), metrics.cpu.percent],
                mem: [...prev.mem.slice(-30), metrics.memory.percent]
            }));
        }
    }, [metrics]);

    if (!metrics) return (
        <div className="panel panel-metrics">
            <div className="panel-header">
                <span className="panel-label"><span className="icon">📊</span> SYSTEM // <span className="accent">METRICS</span></span>
            </div>
            <div className="panel-body" style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', color: 'var(--dim)' }}>Loading...</div>
        </div>
    );

    const GaugeBar = ({ label, value, max, color, unit }) => (
        <div style={{ marginBottom: '6px' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '9px', marginBottom: '2px' }}>
                <span style={{ color: 'var(--dim)', letterSpacing: '1px', textTransform: 'uppercase' }}>{label}</span>
                <span style={{ color, fontWeight: 700 }}>{value}{unit}</span>
            </div>
            <div style={{ height: '4px', background: 'var(--bg-deep)', borderRadius: '2px', overflow: 'hidden' }}>
                <div style={{
                    height: '100%',
                    width: `${Math.min(100, (parseFloat(value) / max) * 100)}%`,
                    background: color,
                    borderRadius: '2px',
                    transition: 'width 0.5s ease',
                    boxShadow: `0 0 4px ${color}40`
                }} />
            </div>
        </div>
    );

    // Professional Recharts Sparkline
    const AreaSparkline = ({ data, color, height = 25 }) => {
        if (!data || data.length < 2) return null;
        const chartData = data.map((v, i) => ({ index: i, value: v }));
        return (
            <div style={{ width: '100%', height: height, marginTop: '2px' }}>
                <ResponsiveContainer>
                    <AreaChart data={chartData} margin={{ top: 0, right: 0, left: 0, bottom: 0 }}>
                        <defs>
                            <linearGradient id={`gradient-${color.replace('#', '')}`} x1="0" y1="0" x2="0" y2="1">
                                <stop offset="5%" stopColor={color} stopOpacity={0.5} />
                                <stop offset="95%" stopColor={color} stopOpacity={0} />
                            </linearGradient>
                        </defs>
                        <Area type="monotone" dataKey="value" stroke={color} fill={`url(#gradient-${color.replace('#', '')})`} strokeWidth={1} isAnimationActive={false} />
                        <YAxis domain={[0, 100]} hide />
                    </AreaChart>
                </ResponsiveContainer>
            </div>
        );
    };

    const cpuColor = metrics.cpu.percent > 80 ? '#ff2244' : metrics.cpu.percent > 50 ? '#ff8800' : '#7fff6e';
    const memColor = metrics.memory.percent > 85 ? '#ff2244' : metrics.memory.percent > 60 ? '#ff8800' : '#6eb5ff';
    const diskPercent = parseFloat(metrics.disk?.percent) || 0;
    const diskColor = diskPercent > 90 ? '#ff2244' : diskPercent > 70 ? '#ff8800' : '#7fff6e';

    return (
        <div className="panel panel-metrics">
            <div className="panel-header">
                <span className="panel-label">
                    <span className="icon">📊</span>
                    ALISS // <span className="accent">SYSTEM METRICS</span>
                </span>
                <span className="badge badge-info">LIVE</span>
            </div>
            <div className="panel-body" style={{ padding: '8px 12px' }}>
                {/* CPU */}
                <GaugeBar label="CPU" value={metrics.cpu.percent} max={100} color={cpuColor} unit="%" />
                <div style={{ marginBottom: '10px' }}>
                    <AreaSparkline data={history.cpu} color={cpuColor} />
                    <div style={{ fontSize: '8px', color: 'var(--dim)', marginTop: '4px' }}>{metrics.cpu.cores} cores — {metrics.cpu.model?.substring(0, 35)}</div>
                </div>

                {/* Memory */}
                <GaugeBar label="MEMORY" value={metrics.memory.percent} max={100} color={memColor} unit="%" />
                <div style={{ marginBottom: '10px' }}>
                    <AreaSparkline data={history.mem} color={memColor} />
                    <div style={{ fontSize: '8px', color: 'var(--dim)', marginTop: '4px' }}>{metrics.memory.used} / {metrics.memory.total}</div>
                </div>

                {/* Disk */}
                <GaugeBar label={`DISK ${metrics.disk?.drive || ''}`} value={diskPercent} max={100} color={diskColor} unit="%" />
                <div style={{ fontSize: '8px', color: 'var(--dim)', marginTop: '2px', marginBottom: '8px' }}>
                    {metrics.disk?.used || '?'} / {metrics.disk?.total || '?'}
                </div>

                {/* System info table */}
                <div style={{ borderTop: '1px solid var(--border)', paddingTop: '6px', fontSize: '9px' }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '2px' }}>
                        <span style={{ color: 'var(--dim)' }}>HOSTNAME</span>
                        <span style={{ color: 'var(--green)' }}>{metrics.network?.hostname}</span>
                    </div>
                    <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '2px' }}>
                        <span style={{ color: 'var(--dim)' }}>PLATFORM</span>
                        <span style={{ color: 'var(--text)' }}>{metrics.system?.platform} {metrics.system?.arch}</span>
                    </div>
                    <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '2px' }}>
                        <span style={{ color: 'var(--dim)' }}>UPTIME</span>
                        <span style={{ color: 'var(--blue)' }}>{metrics.system?.uptime}</span>
                    </div>
                    {metrics.network?.interfaces?.slice(0, 2).map((iface, i) => (
                        <div key={i} style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '2px' }}>
                            <span style={{ color: 'var(--dim)' }}>{iface.name?.substring(0, 12)}</span>
                            <span style={{ color: 'var(--green)', fontSize: '9px' }}>{iface.ip}</span>
                        </div>
                    ))}
                </div>
            </div>
        </div>
    );
}
