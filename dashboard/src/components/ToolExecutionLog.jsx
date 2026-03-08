import { useState, useEffect, useRef } from 'react';

const API = 'http://localhost:3001';

export default function ToolExecutionLog() {
    const [executions, setExecutions] = useState([]);
    const [loading, setLoading] = useState(true);
    const pollIntervalRef = useRef(null);

    const fetchExecutions = async () => {
        try {
            const response = await fetch(`${API}/api/logs/tool-executions?limit=50`);
            const data = await response.json();
            setExecutions(Array.isArray(data) ? data : []);
            setLoading(false);
        } catch (err) {
            console.error('Failed to fetch tool executions:', err);
            setExecutions([]);
            setLoading(false);
        }
    };

    useEffect(() => {
        // Initial load
        fetchExecutions();

        // Poll every 3 seconds for real-time updates
        pollIntervalRef.current = setInterval(() => {
            fetchExecutions();
        }, 3000);

        return () => {
            if (pollIntervalRef.current) {
                clearInterval(pollIntervalRef.current);
            }
        };
    }, []);

    const formatTime = (timestamp) => {
        try {
            return new Date(timestamp).toLocaleTimeString('en-US', { 
                hour12: false, 
                hour: '2-digit', 
                minute: '2-digit', 
                second: '2-digit' 
            });
        } catch (e) {
            return 'N/A';
        }
    };

    return (
        <div style={styles.container}>
            <div style={styles.header}>
                <span style={styles.title}>🤖 AI AUTO-TRIGGERED TOOLS</span>
                <span style={styles.count}>{executions.length} executed</span>
            </div>

            <div style={styles.list}>
                {loading ? (
                    <div style={styles.loading}>Loading...</div>
                ) : executions.length === 0 ? (
                    <div style={styles.empty}>No tool executions yet</div>
                ) : (
                    executions.map((exec, idx) => (
                        <div key={idx} style={styles.row}>
                            <div style={styles.time}>{formatTime(exec.timestamp)}</div>
                            <div style={styles.tool}>{exec.toolName || exec.toolId}</div>
                            <div style={{
                                ...styles.status,
                                color: exec.status === 'SUCCESS' ? '#10b981' : 
                                       exec.status === 'ERROR' ? '#f43f5e' : '#f59e0b'
                            }}>
                                {exec.status}
                            </div>
                            {exec.category && (
                                <div style={styles.category}>{exec.category}</div>
                            )}
                        </div>
                    ))
                )}
            </div>
        </div>
    );
}

const styles = {
    container: {
        display: 'flex',
        flexDirection: 'column',
        height: '100%',
        background: 'var(--bg-panel)',
        border: '1px solid var(--border)',
        borderRadius: '3px',
        fontSize: '10px'
    },
    header: {
        display: 'flex',
        justifyContent: 'space-between',
        alignItems: 'center',
        padding: '8px 12px',
        borderBottom: '1px solid var(--border)',
        background: 'var(--bg-deep)',
        flexShrink: 0
    },
    title: {
        fontSize: '11px',
        fontWeight: 'bold'
    },
    count: {
        fontSize: '9px',
        color: 'var(--dim)'
    },
    list: {
        flex: 1,
        overflowY: 'auto',
        fontSize: '9px',
        fontFamily: 'monospace'
    },
    row: {
        display: 'grid',
        gridTemplateColumns: '60px 1fr 80px 100px',
        gap: '8px',
        padding: '6px 12px',
        borderBottom: '1px solid var(--border)',
        alignItems: 'center',
        whiteSpace: 'nowrap',
        overflow: 'hidden',
        textOverflow: 'ellipsis'
    },
    time: {
        color: 'var(--dim)',
        fontWeight: 'bold'
    },
    tool: {
        color: 'var(--text)',
        overflow: 'hidden',
        textOverflow: 'ellipsis'
    },
    status: {
        fontWeight: 'bold',
        textAlign: 'center'
    },
    category: {
        color: 'var(--dim)',
        fontSize: '8px'
    },
    loading: {
        padding: '20px',
        textAlign: 'center',
        color: 'var(--dim)'
    },
    empty: {
        padding: '20px',
        textAlign: 'center',
        color: 'var(--dim)',
        fontSize: '10px'
    }
};
