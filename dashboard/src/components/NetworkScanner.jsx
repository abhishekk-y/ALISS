import { useEffect, useRef } from 'react';
import ExpandablePanel from './ExpandablePanel';
import DeepNetworkAnalysis from './DeepNetworkAnalysis';

export default function NetworkScanner({ data }) {
    const bodyRef = useRef(null);

    useEffect(() => {
        if (bodyRef.current) {
            bodyRef.current.scrollTop = bodyRef.current.scrollHeight;
        }
    }, [data]);

    const devices = data?.devices || [];

    return (
        <div className="panel panel-network">
            <ExpandablePanel
                title={<>H.A.W.K // <span className="accent">NETWORK SCANNER</span></>}
                icon="🌐"
                badge={`${devices.length} CONNS`}
                deepAnalysis={<DeepNetworkAnalysis data={data} />}
            >
                <div className="panel-body" ref={bodyRef}>
                    {devices.length === 0 ? (
                        <div style={{ color: 'var(--dim)', textAlign: 'center', paddingTop: '20px' }}>
                            <span style={{ color: 'var(--green)' }}>Scanning network...</span>
                        </div>
                    ) : (
                        <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '10px' }}>
                            <thead style={{ position: 'sticky', top: 0, background: 'var(--bg-panel)', zIndex: 10 }}>
                                <tr style={{ fontSize: '9px', color: 'var(--dim)', letterSpacing: '1px', textTransform: 'uppercase' }}>
                                    <th style={{ textAlign: 'left', padding: '4px 2px', borderBottom: '1px solid var(--border)' }}>PROTO</th>
                                    <th style={{ textAlign: 'left', padding: '4px 2px', borderBottom: '1px solid var(--border)' }}>LOCAL</th>
                                    <th style={{ textAlign: 'left', padding: '4px 2px', borderBottom: '1px solid var(--border)' }}>FOREIGN</th>
                                    <th style={{ textAlign: 'left', padding: '4px 2px', borderBottom: '1px solid var(--border)' }}>STATE</th>
                                    <th style={{ textAlign: 'right', padding: '4px 2px', borderBottom: '1px solid var(--border)' }}>PID</th>
                                </tr>
                            </thead>
                            <tbody>
                                {devices.map((d, i) => (
                                    <tr key={i} style={{ borderBottom: '1px solid rgba(26,34,53,0.4)' }}>
                                        <td style={{ padding: '3px 2px', color: 'var(--dim)', fontSize: '9px' }}>{d.proto}</td>
                                        <td style={{ padding: '3px 2px', color: 'var(--neutral)', fontSize: '9px' }}>{d.local}</td>
                                        <td style={{ padding: '3px 2px', color: 'var(--green)', fontSize: '9px' }}>{d.foreign}</td>
                                        <td style={{ padding: '3px 2px', color: d.state === 'ESTABLISHED' || d.state === 'LISTENING' ? 'var(--blue)' : 'var(--dim)', fontSize: '8px' }}>
                                            {d.state}
                                        </td>
                                        <td style={{ padding: '3px 2px', color: 'var(--purple)', textAlign: 'right', fontSize: '9px' }}>{d.pid}</td>
                                    </tr>
                                ))}
                            </tbody>
                        </table>
                    )}
                    {data?.timestamp && (
                        <div style={{ marginTop: '8px', fontSize: '9px', color: 'var(--dim)' }}>
                            Last scan: {new Date(data.timestamp).toLocaleTimeString()}
                        </div>
                    )}
                </div>
            </ExpandablePanel>
        </div>
    );
}
