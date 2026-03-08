import { useEffect, useRef, useState, useMemo } from 'react';
import ExpandablePanel from './ExpandablePanel';
import DeepProcessAnalysis from './DeepProcessAnalysis';

const SUSPICIOUS_NAMES = /mimikatz|ncat|nc\.exe|meterpret|cobaltstrike|psexec|bloodhound|rubeus|empire|sliver|chisel|ligolo|evil-winrm|crackmapexec|sharphound|lazagne|procdump|certutil|bitsadmin|mshta|regsvr32/i;

export default function ProcessScanner({ data }) {
    const bodyRef = useRef(null);
    const [sortBy, setSortBy] = useState('mem');
    const [search, setSearch] = useState('');

    useEffect(() => {
        if (bodyRef.current) {
            bodyRef.current.scrollTop = 0;
        }
    }, [data]);

    const processes = data?.processes || [];
    const stats = data?.stats || {};

    const sorted = useMemo(() => {
        let filtered = processes;
        if (search) {
            const q = search.toLowerCase();
            filtered = processes.filter(p =>
                p.name?.toLowerCase().includes(q) || p.pid?.toString().includes(q) ||
                p.cmdline?.toLowerCase().includes(q)
            );
        }
        return [...filtered].sort((a, b) => {
            if (sortBy === 'mem') return (b.memKB || 0) - (a.memKB || 0);
            if (sortBy === 'pid') return parseInt(a.pid || 0) - parseInt(b.pid || 0);
            if (sortBy === 'name') return (a.name || '').localeCompare(b.name || '');
            if (sortBy === 'threads') return parseInt(b.threads || 0) - parseInt(a.threads || 0);
            return 0;
        });
    }, [processes, sortBy, search]);

    const isSuspicious = (p) => SUSPICIOUS_NAMES.test(p.name) || SUSPICIOUS_NAMES.test(p.cmdline || '');

    return (
        <div className="panel panel-process">
            <ExpandablePanel
                title={<>H.A.W.K // <span className="accent">PROCESS SCANNER</span></>}
                icon="⚙️"
                badge={`${data?.count || 0} PROCS`}
                deepAnalysis={<DeepProcessAnalysis data={data} />}
            >
                {/* Stats bar */}
                <div style={{ display: 'flex', gap: '8px', padding: '3px 6px', background: 'rgba(0,0,0,0.2)', borderBottom: '1px solid var(--border)', fontSize: '8px', color: 'var(--dim)', alignItems: 'center' }}>
                    <span>TOTAL: <b style={{ color: 'var(--green)' }}>{stats.total || 0}</b></span>
                    <span>MEM: <b style={{ color: 'var(--blue)' }}>{stats.totalMemoryMB || 0} MB</b></span>
                    <span>AVG: <b style={{ color: 'var(--neutral)' }}>{stats.avgMemoryMB || 0} MB</b></span>
                    <input
                        type="text" value={search} onChange={e => setSearch(e.target.value)}
                        placeholder="🔍 Filter..."
                        style={{ marginLeft: 'auto', background: 'rgba(0,0,0,0.3)', border: '1px solid var(--border)', color: 'var(--green)', padding: '1px 4px', fontSize: '8px', fontFamily: 'inherit', width: '80px' }}
                    />
                </div>
                <div className="panel-body" ref={bodyRef} style={{ padding: '0' }}>
                    {processes.length === 0 ? (
                        <div style={{ color: 'var(--dim)', textAlign: 'center', paddingTop: '20px' }}>
                            <span style={{ color: 'var(--green)' }}>Scanning processes...</span>
                        </div>
                    ) : (
                        <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '10px' }}>
                            <thead style={{ position: 'sticky', top: 0, background: 'var(--bg-panel)', zIndex: 10 }}>
                                <tr style={{ fontSize: '9px', color: 'var(--dim)', letterSpacing: '1px', textTransform: 'uppercase' }}>
                                    <th onClick={() => setSortBy('pid')} style={{ textAlign: 'left', padding: '4px 6px', borderBottom: '1px solid var(--border)', cursor: 'pointer' }}>PID{sortBy === 'pid' ? ' ▲' : ''}</th>
                                    <th style={{ textAlign: 'left', padding: '4px 6px', borderBottom: '1px solid var(--border)' }}>PPID</th>
                                    <th onClick={() => setSortBy('name')} style={{ textAlign: 'left', padding: '4px 6px', borderBottom: '1px solid var(--border)', cursor: 'pointer' }}>IMAGE{sortBy === 'name' ? ' ▲' : ''}</th>
                                    <th onClick={() => setSortBy('threads')} style={{ textAlign: 'right', padding: '4px 6px', borderBottom: '1px solid var(--border)', cursor: 'pointer' }}>THR{sortBy === 'threads' ? ' ▼' : ''}</th>
                                    <th onClick={() => setSortBy('mem')} style={{ textAlign: 'right', padding: '4px 6px', borderBottom: '1px solid var(--border)', cursor: 'pointer' }}>MEM{sortBy === 'mem' ? ' ▼' : ''}</th>
                                </tr>
                            </thead>
                            <tbody>
                                {sorted.slice(0, 100).map((p, i) => {
                                    const suspicious = isSuspicious(p);
                                    return (
                                        <tr key={i} title={p.cmdline || p.name} style={{
                                            borderBottom: '1px solid rgba(26,34,53,0.4)',
                                            background: suspicious ? 'rgba(255,0,0,0.08)' : i % 2 === 0 ? 'transparent' : 'rgba(255,255,255,0.01)'
                                        }}>
                                            <td style={{ padding: '3px 6px', color: 'var(--blue)' }}>{p.pid}</td>
                                            <td style={{ padding: '3px 6px', color: 'var(--dim)', fontSize: '9px' }}>{p.parentPid || '-'}</td>
                                            <td style={{ padding: '3px 6px', color: suspicious ? 'var(--red)' : 'var(--green)', maxWidth: '120px', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                                                {suspicious && '⚠ '}{p.name}
                                            </td>
                                            <td style={{ padding: '3px 6px', color: 'var(--neutral)', textAlign: 'right' }}>{p.threads}</td>
                                            <td style={{ padding: '3px 6px', color: (p.memKB || 0) > 200000 ? 'var(--orange)' : 'var(--dim)', textAlign: 'right' }}>{p.memory}</td>
                                        </tr>
                                    );
                                })}
                            </tbody>
                        </table>
                    )}
                </div>
            </ExpandablePanel>
        </div>
    );
}
