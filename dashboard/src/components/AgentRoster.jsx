export default function AgentRoster({ agents }) {
    const agentConfig = {
        'HAWK': { icon: '🦅', label: 'H.A.W.K', color: '#6eb5ff' },
        'IRIS': { icon: '🔬', label: 'IRIS', color: '#cc6eff' },
        'AEGIS': { icon: '🛡️', label: 'AEGIS', color: '#ff8800' },
        'SCRIBE': { icon: '📋', label: 'SCRIBE', color: '#7fff6e' },
        'AEGIS-X': { icon: '👁️', label: 'AEGIS-X', color: '#ff2244' },
    };

    const statusColor = (status) => {
        switch (status) {
            case 'HUNTING': case 'INVESTIGATING': case 'DEFENDING': case 'WRITING': case 'MONITORING': return '#7fff6e';
            case 'ALERT': case 'LOCKDOWN': return '#ff2244';
            case 'AWAITING': case 'CORRELATING': return '#ff8800';
            default: return '#8899bb';
        }
    };

    const agentList = agents?.length ? agents : [
        { agent_name: 'HAWK', status: 'STANDBY', last_action: 'Initializing...' },
        { agent_name: 'IRIS', status: 'STANDBY', last_action: 'Initializing...' },
        { agent_name: 'AEGIS', status: 'STANDBY', last_action: 'Initializing...' },
        { agent_name: 'SCRIBE', status: 'STANDBY', last_action: 'Initializing...' },
        { agent_name: 'AEGIS-X', status: 'STANDBY', last_action: 'Initializing...' },
    ];

    return (
        <div className="agent-roster">
            <span className="roster-label">AGENT ROSTER</span>
            {agentList.map((agent) => {
                const config = agentConfig[agent.agent_name] || { icon: '●', label: agent.agent_name, color: '#8899bb' };
                return (
                    <div key={agent.agent_name} className="agent-tag" style={{ borderColor: `${config.color}33`, padding: '3px 8px' }}>
                        <span style={{ fontSize: '11px' }}>{config.icon}</span>
                        <span style={{ color: config.color, fontSize: '9px' }}>{config.label}</span>
                        <span className="pulse-dot" style={{
                            background: statusColor(agent.status),
                            boxShadow: `0 0 6px ${statusColor(agent.status)}`,
                            width: '4px',
                            height: '4px',
                            marginRight: '2px'
                        }}></span>
                        <span style={{ color: statusColor(agent.status), fontSize: '8px' }}>
                            {agent.status}
                        </span>
                        <span style={{ color: 'var(--dim)', fontSize: '8px', maxWidth: '120px', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                            {agent.last_action}
                        </span>
                    </div>
                );
            })}
        </div>
    );
}
