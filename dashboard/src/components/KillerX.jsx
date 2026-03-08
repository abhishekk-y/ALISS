import { useState } from 'react';
import ToolExecutionLog from './ToolExecutionLog';

const API = 'http://localhost:3001';

export default function KillerX({ investigation, actions }) {
    const [wipexLoading, setWipexLoading] = useState(false);
    const [actionStatus, setActionStatus] = useState({});

    const timeline = investigation?.timeline || investigation?.investigation?.timeline || [];
    const attackProfile = investigation?.investigation || investigation || null;
    const actionList = actions?.actions || [];

    const handleAction = async (actionName) => {
        setActionStatus(prev => ({ ...prev, [actionName]: 'executing' }));
        try {
            await fetch(`${API}/api/action`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ action: actionName })
            });
            setActionStatus(prev => ({ ...prev, [actionName]: 'done' }));
        } catch (e) {
            setActionStatus(prev => ({ ...prev, [actionName]: 'error' }));
        }
    };

    const handleWipeX = async () => {
        setWipexLoading(true);
        try {
            const res = await fetch(`${API}/api/wipex`, { method: 'POST' });
            const blob = await res.blob();
            const url = URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url;
            a.download = 'WipeX-Certificate.pdf';
            a.click();
            URL.revokeObjectURL(url);
        } catch (e) {
            console.error('WipeX error:', e);
        }
        setWipexLoading(false);
    };

    return (
        <div className="panel panel-killer">
            <div className="panel-header">
                <span className="panel-label">
                    <span className="icon">⚔️</span>
                    KILLER-X // <span className="accent" style={{ color: 'var(--red)' }}>INVESTIGATION ENGINE</span>
                </span>
                {attackProfile && (
                    <span className="badge badge-critical">
                        {attackProfile.severity || 'ACTIVE'}
                    </span>
                )}
            </div>
            <div className="panel-body">
                {!attackProfile && !timeline.length ? (
                    <div style={{ color: 'var(--dim)', textAlign: 'center', paddingTop: '20px' }}>
                        <div style={{ fontSize: '13px', marginBottom: '8px' }}>No active investigation</div>
                        <div style={{ fontSize: '10px' }}>
                            Waiting for H.A.W.K threat detection or manual log submission...
                        </div>
                    </div>
                ) : (
                    <>
                        {/* Attack Profile Summary */}
                        {attackProfile && (
                            <div style={{ marginBottom: '12px', padding: '8px', background: 'var(--bg-deep)', borderRadius: '3px', border: '1px solid var(--border)' }}>
                                <div style={{ fontSize: '9px', color: 'var(--dim)', letterSpacing: '2px', textTransform: 'uppercase', marginBottom: '6px' }}>
                                    ATTACK PROFILE — CONFIDENCE {attackProfile.confidence || '??'}%
                                </div>
                                <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '4px', fontSize: '10px' }}>
                                    <div><span style={{ color: 'var(--dim)' }}>ENTRY:</span> <span style={{ color: 'var(--red)' }}>{attackProfile.entry_vector}</span></div>
                                    <div><span style={{ color: 'var(--dim)' }}>ATTACKER:</span> <span style={{ color: 'var(--red)' }}>{attackProfile.attacker_ip}</span></div>
                                    <div><span style={{ color: 'var(--dim)' }}>PERSISTENCE:</span> <span style={{ color: 'var(--orange)' }}>{attackProfile.persistence}</span></div>
                                    <div><span style={{ color: 'var(--dim)' }}>INTENT:</span> <span style={{ color: 'var(--orange)' }}>{attackProfile.intent}</span></div>
                                </div>
                            </div>
                        )}

                        {/* Timeline */}
                        {timeline.length > 0 && (
                            <div style={{ marginBottom: '12px' }}>
                                <div style={{ fontSize: '9px', color: 'var(--dim)', letterSpacing: '2px', textTransform: 'uppercase', marginBottom: '6px' }}>
                                    ATTACK TIMELINE
                                </div>
                                {timeline.map((t, i) => (
                                    <div key={i} className={`timeline-entry ${i === timeline.length - 1 ? 'critical' : ''}`}>
                                        <span className="time">{t.time}</span>
                                        <span className="event">{t.event}</span>
                                    </div>
                                ))}
                            </div>
                        )}

                        {/* Recommended Actions */}
                        {actionList.length > 0 && (
                            <div style={{ marginBottom: '8px' }}>
                                <div style={{ fontSize: '9px', color: 'var(--dim)', letterSpacing: '2px', textTransform: 'uppercase', marginBottom: '6px' }}>
                                    RECOMMENDED ACTIONS
                                </div>
                                {actionList.map((a, i) => (
                                    <div key={i} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '4px 0', borderBottom: '1px solid var(--border)' }}>
                                        <div>
                                            <span style={{ fontSize: '11px', color: 'var(--text)' }}>{a.action}</span>
                                            <span style={{ fontSize: '9px', color: 'var(--dim)', marginLeft: '8px' }}>Risk: {a.risk}</span>
                                        </div>
                                        <button
                                            className={`btn btn-${a.risk === 'HIGH' ? 'red' : a.risk === 'MEDIUM' ? 'orange' : 'green'}`}
                                            onClick={() => handleAction(a.action)}
                                            disabled={actionStatus[a.action] === 'executing'}
                                            style={{ fontSize: '9px', padding: '3px 8px' }}
                                        >
                                            {actionStatus[a.action] === 'done' ? '✓ DONE' : actionStatus[a.action] === 'executing' ? '...' : 'EXECUTE'}
                                        </button>
                                    </div>
                                ))}
                            </div>
                        )}
                        
                        {/* Live Tool Execution Log */}
                        <div style={{ marginTop: '12px', padding: '8px', background: 'var(--bg-deep)', borderRadius: '3px', border: '1px solid var(--border)' }}>
                            <ToolExecutionLog />
                        </div>
                    </>
                )}
            </div>
            <div className="action-row">
                <button className="btn btn-red" onClick={() => handleAction('ISOLATE')}>ISOLATE</button>
                <button className="btn btn-orange" onClick={() => handleAction('KILL PROC')}>KILL PROC</button>
                <button className="btn btn-blue" onClick={() => handleAction('BLOCK IP')}>BLOCK IP</button>
                <button className="btn" onClick={() => handleAction('QUARANTINE')}>QUARANTINE</button>
            </div>
        </div>
    );
}
