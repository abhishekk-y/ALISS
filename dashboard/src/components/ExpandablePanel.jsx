import { useState, useEffect } from 'react';

export default function ExpandablePanel({ title, icon, badge, badgeClass, children, deepAnalysis }) {
    const [expanded, setExpanded] = useState(false);

    useEffect(() => {
        const handleEsc = (e) => { if (e.key === 'Escape') setExpanded(false); };
        if (expanded) window.addEventListener('keydown', handleEsc);
        return () => window.removeEventListener('keydown', handleEsc);
    }, [expanded]);

    return (
        <>
            {/* Normal panel header with expand button */}
            <div className="panel-header" style={{ cursor: 'pointer' }} onClick={() => setExpanded(true)}>
                <span className="panel-label">
                    <span className="icon">{icon}</span>
                    {title}
                </span>
                <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                    {badge && <span className={`badge ${badgeClass || 'badge-info'}`}>{badge}</span>}
                    <button
                        className="expand-btn"
                        onClick={(e) => { e.stopPropagation(); setExpanded(true); }}
                        title="Expand for deep analysis"
                        style={{
                            background: 'none', border: '1px solid var(--border)', borderRadius: '2px',
                            color: 'var(--dim)', cursor: 'pointer', padding: '2px 5px', fontSize: '9px',
                            fontFamily: 'var(--font)', letterSpacing: '1px', transition: 'all 0.2s'
                        }}
                        onMouseEnter={e => { e.target.style.borderColor = 'var(--blue)'; e.target.style.color = 'var(--blue)'; }}
                        onMouseLeave={e => { e.target.style.borderColor = 'var(--border)'; e.target.style.color = 'var(--dim)'; }}
                    >
                        ⛶
                    </button>
                </div>
            </div>

            {/* Normal content */}
            {children}

            {/* Fullscreen modal overlay */}
            {expanded && (
                <div style={{
                    position: 'fixed', top: 0, left: 0, right: 0, bottom: 0,
                    background: 'rgba(5,8,14,0.95)', zIndex: 9999,
                    display: 'flex', flexDirection: 'column',
                    animation: 'fadeIn 0.2s ease'
                }}>
                    {/* Modal Header */}
                    <div style={{
                        display: 'flex', alignItems: 'center', justifyContent: 'space-between',
                        padding: '12px 24px', borderBottom: '1px solid var(--border)',
                        background: 'var(--bg-surface)'
                    }}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
                            <span style={{ fontSize: '18px' }}>{icon}</span>
                            <span style={{ fontSize: '13px', fontWeight: 700, letterSpacing: '3px', textTransform: 'uppercase', color: 'var(--text-bright)' }}>
                                {title}
                            </span>
                            <span className="badge badge-warning" style={{ fontSize: '8px' }}>DEEP ANALYSIS</span>
                        </div>
                        <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
                            <span style={{ fontSize: '9px', color: 'var(--dim)' }}>PRESS ESC TO CLOSE</span>
                            <button
                                onClick={() => setExpanded(false)}
                                style={{
                                    background: 'none', border: '1px solid var(--border)', borderRadius: '2px',
                                    color: 'var(--red)', cursor: 'pointer', padding: '4px 10px', fontSize: '10px',
                                    fontFamily: 'var(--font)', fontWeight: 600, letterSpacing: '1px'
                                }}
                            >
                                X CLOSE
                            </button>
                        </div>
                    </div>

                    {/* Modal Body — Deep Analysis */}
                    <div style={{ flex: 1, overflow: 'auto', padding: '16px 24px' }}>
                        {deepAnalysis}
                    </div>
                </div>
            )}
        </>
    );
}
