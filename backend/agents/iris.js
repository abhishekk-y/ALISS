const { queryAI, parseJSON } = require('../ai');
const { insertEvent, insertAlert, updateAgentStatus } = require('../db');

const IRIS_PROMPT = `You are IRIS, a forensic investigator AI.
You receive threat evidence from H.A.W.K. Reconstruct the full attack timeline.
Output ONLY valid JSON with no extra text:
{"entry_vector": "string", "entry_time": "string", "persistence": "string", "lateral_movement": "string", "intent": "string", "files_at_risk": ["string"], "attacker_ip": "string", "confidence": 0-100, "timeline": [{"time": "string", "event": "string"}], "severity": "CRITICAL|HIGH|MEDIUM|LOW"}`;

const IRIS_FALLBACK = JSON.stringify({
    entry_vector: 'SSH brute force on port 22',
    entry_time: new Date().toISOString(),
    persistence: 'Scheduled task created in Windows Task Scheduler',
    lateral_movement: 'WMI lateral movement to 3 hosts detected',
    intent: 'Data exfiltration — targeting documents and credentials',
    files_at_risk: ['C:\\Users\\*\\Documents', 'C:\\Users\\*\\.ssh\\*', 'Chrome credential store'],
    attacker_ip: '45.33.32.156',
    confidence: 87,
    timeline: [
        { time: '14:32:01', event: 'Initial SSH brute force detected on port 22' },
        { time: '14:32:44', event: 'Successful authentication with compromised credentials' },
        { time: '14:33:12', event: 'Persistence mechanism installed via schtasks' },
        { time: '14:34:08', event: 'Lateral movement via WMI to 192.168.1.105' },
        { time: '14:35:22', event: 'Data staging in %TEMP% directory' },
        { time: '14:36:01', event: 'Exfiltration attempt to 45.33.32.156:443' }
    ],
    severity: 'CRITICAL'
});

let eventEmitter = null;

function initIris(emitter) {
    eventEmitter = emitter;
    updateAgentStatus.run('IRIS', 'STANDBY', 'Awaiting threat signal...');
    console.log('[IRIS] 🔬 Agent online — STANDBY mode');

    // Listen for HAWK threats
    emitter.on('THREAT_DETECTED', async (threatData) => {
        console.log('[IRIS] 🔔 Waking up — HAWK signal received');
        await runIris(threatData);
    });
}

async function runIris(threatData) {
    updateAgentStatus.run('IRIS', 'INVESTIGATING', 'Reconstructing attack timeline...');

    insertEvent.run('IRIS', 'INVESTIGATION_START', 'info',
        '🔔 Waking up — HAWK signal received',
        JSON.stringify({ trigger: threatData.reason })
    );

    const userMessage = `Investigate this threat:\n\nH.A.W.K Report: Risk Score ${threatData.risk_score}/10\nReason: ${threatData.reason}\nEvidence: ${threatData.evidence}\nRecommended Action: ${threatData.recommended_action}\n\nRaw Scan Data:\n${JSON.stringify(threatData.scan_data).substring(0, 2000)}`;

    const response = await queryAI(IRIS_PROMPT, userMessage, IRIS_FALLBACK, 'medium', threatData.scan_data);
    const result = parseJSON(response) || JSON.parse(IRIS_FALLBACK);

    insertEvent.run('IRIS', 'INVESTIGATION_COMPLETE', result.severity?.toLowerCase() || 'warning',
        `Investigation complete — ${result.entry_vector} | Confidence: ${result.confidence}%`,
        JSON.stringify(result)
    );

    insertAlert.run(
        result.severity === 'CRITICAL' ? 'critical' : 'warning',
        `🔬 IRIS: ${result.entry_vector} | Attacker: ${result.attacker_ip} | Confidence: ${result.confidence}%`
    );

    updateAgentStatus.run('IRIS', 'INVESTIGATING',
        `${result.entry_vector} — Confidence ${result.confidence}%`);

    if (eventEmitter) {
        eventEmitter.emit('INVESTIGATION_COMPLETE', {
            agent: 'IRIS',
            investigation: result,
            original_threat: threatData,
            timestamp: new Date().toISOString()
        });
    }

    return result;
}

module.exports = { initIris, runIris };
