import { useMemo } from 'react';

export default function DeepProcessAnalysis({ data }) {
    const processes = data?.processes || [];

    const analysis = useMemo(() => {
        // Memory analysis — use memKB for reliable sorting
        const sorted = [...processes].sort((a, b) => (b.memKB || 0) - (a.memKB || 0));

        const totalMem = sorted.reduce((sum, p) => sum + (p.memKB || 0), 0);
        const top10 = sorted.slice(0, 10);
        const top10Mem = top10.reduce((sum, p) => sum + (p.memKB || 0), 0);

        // Thread analysis
        const highThread = sorted.filter(p => parseInt(p.threads) > 20);
        const totalThreads = sorted.reduce((sum, p) => sum + (parseInt(p.threads) || 0), 0);

        // Suspicious process names
        const suspiciousPatterns = ['cmd', 'powershell', 'pwsh', 'python', 'nc', 'nmap', 'wireshark', 'mimikatz', 'metasploit', 'meterpreter', 'cobalt', 'rubeus', 'bloodhound', 'psexec', 'crackmapexec', 'sliver', 'empire', 'lazagne'];
        const suspicious = sorted.filter(p =>
            suspiciousPatterns.some(s => p.name?.toLowerCase().includes(s)) ||
            suspiciousPatterns.some(s => (p.cmdline || '').toLowerCase().includes(s))
        );

        // Processes with interesting command lines
        const withCmdline = sorted.filter(p => p.cmdline && p.cmdline.length > 5);

        // System vs application
        const systemProcs = ['System', 'svchost', 'csrss', 'lsass', 'smss', 'wininit', 'winlogon', 'services', 'dwm', 'conhost', 'RuntimeBroker', 'Registry'];
        const systemCount = sorted.filter(p => systemProcs.some(s => p.name?.includes(s))).length;
        const appCount = sorted.length - systemCount;

        return { sorted, totalMem, top10, top10Mem, highThread, totalThreads, suspicious, withCmdline, systemCount, appCount };
    }, [processes]);

    const StatCard = ({ label, value, color, sub }) => (
        <div style={{ background: 'var(--bg-panel)', border: '1px solid var(--border)', borderRadius: '3px', padding: '12px 16px', textAlign: 'center', flex: 1 }}>
            <div style={{ fontSize: '24px', fontWeight: 700, color }}>{value}</div>
            <div style={{ fontSize: '8px', color: 'var(--dim)', letterSpacing: '2px', textTransform: 'uppercase', marginTop: '4px' }}>{label}</div>
            {sub && <div style={{ fontSize: '9px', color: 'var(--neutral)', marginTop: '2px' }}>{sub}</div>}
        </div>
    );

    return (
        <div style={{ color: 'var(--text)' }}>
            {/* Header Stats */}
            <div style={{ display: 'flex', gap: '8px', marginBottom: '16px' }}>
                <StatCard label="TOTAL PROCESSES" value={processes.length} color="var(--blue)" />
                <StatCard label="TOTAL MEMORY" value={`${Math.round(analysis.totalMem / 1024)} MB`} color="var(--green)" />
                <StatCard label="TOTAL THREADS" value={analysis.totalThreads} color="var(--purple)" />
                <StatCard label="SYSTEM PROCS" value={analysis.systemCount} color="var(--dim)" />
                <StatCard label="APP PROCS" value={analysis.appCount} color="var(--blue)" />
                <StatCard label="SUSPICIOUS" value={analysis.suspicious.length} color={analysis.suspicious.length > 0 ? 'var(--red)' : 'var(--green)'} />
            </div>

            {/* Top memory consumers */}
            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '12px', marginBottom: '12px' }}>
                <div style={{ background: 'var(--bg-panel)', border: '1px solid var(--border)', borderRadius: '3px', padding: '12px' }}>
                    <div style={{ fontSize: '10px', fontWeight: 600, letterSpacing: '2px', color: 'var(--dim)', marginBottom: '8px' }}>TOP 10 MEMORY CONSUMERS</div>
                    {analysis.top10.map((p, i) => {
                        const mem = p.memKB || 0;
                        const pct = analysis.totalMem > 0 ? (mem / analysis.totalMem * 100) : 0;
                        return (
                            <div key={i} style={{ marginBottom: '4px' }}>
                                <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '9px', marginBottom: '2px' }}>
                                    <span style={{ color: 'var(--green)' }}>{p.name} <span style={{ color: 'var(--dim)' }}>PID:{p.pid}{p.parentPid ? ` PPID:${p.parentPid}` : ''}</span></span>
                                    <span style={{ color: 'var(--blue)' }}>{Math.round(mem / 1024)} MB ({pct.toFixed(1)}%)</span>
                                </div>
                                <div style={{ height: '3px', background: 'var(--bg-deep)', borderRadius: '2px', overflow: 'hidden' }}>
                                    <div style={{ height: '100%', width: `${Math.min(100, pct * 2)}%`, background: `var(--${i < 3 ? 'blue' : 'neutral'})`, borderRadius: '2px', transition: 'width 0.5s' }} />
                                </div>
                            </div>
                        );
                    })}
                </div>

                <div style={{ background: 'var(--bg-panel)', border: '1px solid var(--border)', borderRadius: '3px', padding: '12px' }}>
                    <div style={{ fontSize: '10px', fontWeight: 600, letterSpacing: '2px', color: 'var(--dim)', marginBottom: '8px' }}>HIGH THREAD PROCESSES ({analysis.highThread.length})</div>
                    <div style={{ maxHeight: '240px', overflow: 'auto' }}>
                        {analysis.highThread.map((p, i) => (
                            <div key={i} style={{ display: 'flex', justifyContent: 'space-between', padding: '3px 0', borderBottom: '1px solid rgba(22,31,46,0.5)', fontSize: '10px' }}>
                                <span style={{ color: 'var(--green)' }}>{p.name}</span>
                                <div>
                                    <span style={{ color: 'var(--purple)', marginRight: '8px' }}>{p.threads} threads</span>
                                    <span style={{ color: 'var(--dim)' }}>PID:{p.pid}</span>
                                </div>
                            </div>
                        ))}
                    </div>
                </div>
            </div>

            {/* Suspicious Processes */}
            {analysis.suspicious.length > 0 && (
                <div style={{ background: 'rgba(244,63,94,0.05)', border: '1px solid rgba(244,63,94,0.3)', borderRadius: '3px', padding: '12px', marginBottom: '12px' }}>
                    <div style={{ fontSize: '10px', fontWeight: 600, letterSpacing: '2px', color: 'var(--red)', marginBottom: '8px' }}>⚠ SUSPICIOUS PROCESSES DETECTED</div>
                    {analysis.suspicious.map((p, i) => (
                        <div key={i} style={{ display: 'flex', justifyContent: 'space-between', padding: '4px 0', borderBottom: '1px solid rgba(244,63,94,0.15)', fontSize: '10px' }}>
                            <span style={{ color: 'var(--red)' }}>{p.name}</span>
                            <span style={{ color: 'var(--dim)' }}>PID:{p.pid} | {p.memory} | {p.threads} threads</span>
                        </div>
                    ))}
                </div>
            )}

            {/* Full process table */}
            <div style={{ background: 'var(--bg-panel)', border: '1px solid var(--border)', borderRadius: '3px', padding: '12px' }}>
                <div style={{ fontSize: '10px', fontWeight: 600, letterSpacing: '2px', color: 'var(--dim)', marginBottom: '8px' }}>FULL PROCESS TABLE — WMI Enriched</div>
                <div style={{ maxHeight: '300px', overflow: 'auto' }}>
                    <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '10px' }}>
                        <thead style={{ position: 'sticky', top: 0, background: 'var(--bg-panel)' }}>
                            <tr style={{ fontSize: '9px', color: 'var(--dim)', letterSpacing: '1px' }}>
                                <th style={{ textAlign: 'left', padding: '4px 6px', borderBottom: '1px solid var(--border)' }}>PID</th>
                                <th style={{ textAlign: 'left', padding: '4px 6px', borderBottom: '1px solid var(--border)' }}>PPID</th>
                                <th style={{ textAlign: 'left', padding: '4px 6px', borderBottom: '1px solid var(--border)' }}>IMAGE NAME</th>
                                <th style={{ textAlign: 'right', padding: '4px 6px', borderBottom: '1px solid var(--border)' }}>THREADS</th>
                                <th style={{ textAlign: 'right', padding: '4px 6px', borderBottom: '1px solid var(--border)' }}>MEMORY</th>
                                <th style={{ textAlign: 'left', padding: '4px 6px', borderBottom: '1px solid var(--border)' }}>COMMAND LINE</th>
                            </tr>
                        </thead>
                        <tbody>
                            {analysis.sorted.map((p, i) => (
                                <tr key={i} title={p.cmdline || ''} style={{ borderBottom: '1px solid rgba(22,31,46,0.3)', background: i % 2 === 0 ? 'transparent' : 'rgba(255,255,255,0.01)' }}>
                                    <td style={{ padding: '3px 6px', color: 'var(--blue)' }}>{p.pid}</td>
                                    <td style={{ padding: '3px 6px', color: 'var(--dim)', fontSize: '9px' }}>{p.parentPid || '-'}</td>
                                    <td style={{ padding: '3px 6px', color: 'var(--green)' }}>{p.name}</td>
                                    <td style={{ padding: '3px 6px', color: 'var(--neutral)', textAlign: 'right' }}>{p.threads}</td>
                                    <td style={{ padding: '3px 6px', color: 'var(--dim)', textAlign: 'right' }}>{p.memory}</td>
                                    <td style={{ padding: '3px 6px', color: 'var(--dim)', fontSize: '9px', maxWidth: '200px', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{p.cmdline || ''}</td>
                                </tr>
                            ))}
                        </tbody>
                    </table>
                </div>
            </div>
        </div>
    );
}
