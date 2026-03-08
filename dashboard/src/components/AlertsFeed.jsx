import { useEffect, useRef } from 'react';

export default function AlertsFeed({ alerts }) {
    const bodyRef = useRef(null);

    useEffect(() => {
        if (bodyRef.current) {
            bodyRef.current.scrollTop = 0;
        }
    }, [alerts]);

    return (
        <div className="panel panel-alerts">
            <div className="panel-header">
                <span className="panel-label">
                    <span className="icon">🔴</span>
                    ALISS // <span className="accent" style={{ color: 'var(--red)' }}>LIVE ALERTS FEED</span>
                </span>
                {alerts?.length > 0 && (
                    <span className="badge badge-critical">
                        <span className="pulse-dot red" style={{ width: '4px', height: '4px', marginRight: '4px' }}></span>
                        {alerts.length}
                    </span>
                )}
            </div>
            <div className="panel-body" ref={bodyRef}>
                {(!alerts || alerts.length === 0) ? (
                    <div style={{ color: 'var(--dim)', textAlign: 'center', paddingTop: '20px' }}>
                        <span style={{ color: 'var(--green)' }}>No active alerts — system nominal</span>
                    </div>
                ) : (
                    alerts.map((alert, i) => (
                        <div key={i} className="log-entry" style={{
                            borderLeft: `2px solid ${alert.severity === 'critical' ? 'var(--red)' : 'var(--orange)'}`,
                            paddingLeft: '8px',
                            marginBottom: '4px',
                            animation: i === 0 ? 'fadeIn 0.3s ease' : 'none'
                        }}>
                            <span className="pulse-dot" style={{
                                background: alert.severity === 'critical' ? 'var(--red)' : 'var(--orange)',
                                boxShadow: `0 0 6px ${alert.severity === 'critical' ? 'var(--red)' : 'var(--orange)'}`,
                                flexShrink: 0,
                                marginTop: '4px'
                            }}></span>
                            <div style={{ flex: 1 }}>
                                <div style={{
                                    color: alert.severity === 'critical' ? 'var(--red)' : 'var(--orange)',
                                    fontSize: '11px',
                                    lineHeight: 1.4
                                }}>
                                    {alert.message}
                                </div>
                                <div style={{ fontSize: '9px', color: 'var(--dim)', marginTop: '2px' }}>
                                    {alert.timestamp ? new Date(alert.timestamp).toLocaleTimeString() : ''}
                                </div>
                            </div>
                        </div>
                    ))
                )}
            </div>
        </div>
    );
}
