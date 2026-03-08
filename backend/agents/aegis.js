const { queryAI, parseJSON } = require('../ai');
const { insertEvent, insertAlert, updateAgentStatus } = require('../db');

const AEGIS_PROMPT = `You are AEGIS, a defensive action AI for a Security Operations Centre.
You receive an attack profile from IRIS forensic investigation. Recommend containment actions.
Output ONLY valid JSON with no extra text:
{"actions": [{"action": "string", "reason": "string", "risk": "LOW|MEDIUM|HIGH", "command": "string"}], "priority_action": "string", "estimated_damage_if_ignored": "string"}`;

const AEGIS_FALLBACK = JSON.stringify({
    actions: [
        { action: 'ISOLATE HOST', reason: 'Prevent lateral movement to additional systems', risk: 'MEDIUM', command: 'netsh advfirewall set allprofiles state on && netsh advfirewall firewall add rule name="ISOLATE" dir=out action=block' },
        { action: 'BLOCK IP 45.33.32.156', reason: 'Block C2 communication channel', risk: 'LOW', command: 'netsh advfirewall firewall add rule name="BLOCK_C2" dir=out action=block remoteip=45.33.32.156' },
        { action: 'KILL PROCESS svchost_suspicious.exe', reason: 'Terminate malicious process maintaining persistence', risk: 'MEDIUM', command: 'taskkill /F /PID 4821' },
        { action: 'REVOKE CREDENTIALS', reason: 'Compromised credentials must be rotated immediately', risk: 'LOW', command: 'net user compromised_user /active:no' }
    ],
    priority_action: 'ISOLATE HOST — prevent further lateral movement immediately',
    estimated_damage_if_ignored: 'Full credential theft, data exfiltration of ~2.3GB sensitive files, potential ransomware deployment within 15 minutes'
});

let eventEmitter = null;

function initAegis(emitter) {
    eventEmitter = emitter;
    updateAgentStatus.run('AEGIS', 'STANDBY', 'Defense systems ready.');
    console.log('[AEGIS] 🛡️ Agent online — STANDBY mode');

    emitter.on('INVESTIGATION_COMPLETE', async (data) => {
        console.log('[AEGIS] ⚔️ Waking up — IRIS investigation received');
        await runAegis(data);
    });
}

async function runAegis(investigationData) {
    updateAgentStatus.run('AEGIS', 'DEFENDING', 'Evaluating containment options...');

    insertEvent.run('AEGIS', 'DEFENSE_ACTIVATED', 'warning',
        'Evaluating containment. Generating action recommendations...',
        JSON.stringify({ trigger: 'INVESTIGATION_COMPLETE' })
    );

    const userMessage = `Generate containment actions for this attack:\n\n${JSON.stringify(investigationData.investigation)}`;

    const response = await queryAI(AEGIS_PROMPT, userMessage, AEGIS_FALLBACK, 'medium');
    const result = parseJSON(response) || JSON.parse(AEGIS_FALLBACK);

    insertEvent.run('AEGIS', 'ACTIONS_RECOMMENDED', 'warning',
        `Recommending: ${result.priority_action}`,
        JSON.stringify(result)
    );

    insertAlert.run('warning',
        `🛡️ AEGIS: ${result.priority_action} | Damage if ignored: ${result.estimated_damage_if_ignored?.substring(0, 100)}`
    );

    updateAgentStatus.run('AEGIS', 'DEFENDING',
        `Awaiting approval: ${result.priority_action?.substring(0, 60)}`);

    if (eventEmitter) {
        eventEmitter.emit('ACTIONS_RECOMMENDED', {
            agent: 'AEGIS',
            actions: result,
            investigation: investigationData,
            timestamp: new Date().toISOString()
        });
    }

    return result;
}

async function executeAction(actionName) {
    updateAgentStatus.run('AEGIS', 'EXECUTING', `Executing: ${actionName}`);

    insertEvent.run('AEGIS', 'ACTION_EXECUTED', 'critical',
        `✅ Action executed: ${actionName} (simulated for safety)`,
        JSON.stringify({ action: actionName, simulated: true })
    );

    // Simulate execution delay
    await new Promise(r => setTimeout(r, 1000));

    updateAgentStatus.run('AEGIS', 'STANDBY', `Last action: ${actionName} — completed`);

    return { success: true, action: actionName, simulated: true };
}

module.exports = { initAegis, runAegis, executeAction };
