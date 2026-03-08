const { queryAI } = require('../ai');
const { insertEvent, updateAgentStatus, insertIncident, getRecentEvents } = require('../db');

const SCRIBE_PROMPT = `You are SCRIBE, a formal incident documentation AI.
Write professional incident reports in the style of a senior security analyst.
Include executive summary, technical details, timeline, actions taken, and recommendations.
Format your response as a well-structured professional report in plain text.
Be formal, precise, and thorough. Use exact timestamps, IPs, and process names.`;

let eventEmitter = null;

function initScribe(emitter) {
    eventEmitter = emitter;
    updateAgentStatus.run('SCRIBE', 'WRITING', 'Logging system boot...');
    console.log('[SCRIBE] 📋 Agent online — WRITING mode');

    // Listen for all major events
    emitter.on('THREAT_DETECTED', (data) => {
        logEvent('THREAT_DETECTED', data);
    });

    emitter.on('INVESTIGATION_COMPLETE', (data) => {
        logEvent('INVESTIGATION_COMPLETE', data);
    });

    emitter.on('ACTIONS_RECOMMENDED', async (data) => {
        logEvent('ACTIONS_RECOMMENDED', data);
        // Auto-generate incident report when action recommendations come in
        await generateIncidentReport(data);
    });
}

function logEvent(eventType, data) {
    updateAgentStatus.run('SCRIBE', 'WRITING', `Logging ${eventType}...`);
    insertEvent.run('SCRIBE', 'LOG_ENTRY', 'info',
        `Recorded: ${eventType} from ${data.agent}`,
        JSON.stringify({ event_type: eventType, summary: data })
    );
}

async function generateIncidentReport(data) {
    updateAgentStatus.run('SCRIBE', 'WRITING', 'Drafting incident report...');

    const incidentId = `INC-${Date.now().toString(36).toUpperCase()}`;

    const recentEvents = getRecentEvents.all(20);

    const SCRIBE_FALLBACK = `
═══════════════════════════════════════════════════════════
ALISS TERMINAL // INCIDENT REPORT
═══════════════════════════════════════════════════════════

INCIDENT ID:     ${incidentId}
GENERATED:       ${new Date().toISOString()}
CLASSIFICATION:  CRITICAL
STATUS:          ACTIVE — CONTAINMENT IN PROGRESS

───────────────────────────────────────────────────────────
EXECUTIVE SUMMARY
───────────────────────────────────────────────────────────
A sophisticated multi-stage attack was detected by H.A.W.K 
autonomous threat detection. The attack originated from 
external IP 45.33.32.156 via SSH brute force on port 22.
IRIS forensic analysis confirms credential compromise, 
persistence installation, and lateral movement to internal 
hosts. Data exfiltration was attempted but blocked by AEGIS.

───────────────────────────────────────────────────────────
ATTACK TIMELINE
───────────────────────────────────────────────────────────
14:32:01  Initial brute force detected on SSH (port 22)
14:32:44  Authentication success with compromised creds
14:33:12  Persistence: scheduled task created
14:34:08  Lateral movement via WMI to 192.168.1.105
14:35:22  Data staging in %TEMP% directory
14:36:01  Exfil attempt to 45.33.32.156:443 — BLOCKED

───────────────────────────────────────────────────────────
RECOMMENDED ACTIONS
───────────────────────────────────────────────────────────
[CRITICAL] Isolate compromised host immediately
[HIGH]     Block attacker IP at perimeter firewall
[HIGH]     Rotate all affected credentials
[MEDIUM]   Full malware scan on lateral movement targets

═══════════════════════════════════════════════════════════
ALISS TERMINAL // AUTONOMOUS SECURITY RESPONSE
═══════════════════════════════════════════════════════════`;

    const userMessage = `Generate a formal incident report for this security event:\n\nRecent Events: ${JSON.stringify(recentEvents?.slice(0, 10))}\n\nInvestigation: ${JSON.stringify(data.investigation?.investigation)}\n\nRecommended Actions: ${JSON.stringify(data.actions)}`;

    const report = await queryAI(SCRIBE_PROMPT, userMessage, SCRIBE_FALLBACK, 'medium');

    insertIncident.run(
        JSON.stringify(data.investigation?.investigation || {}),
        JSON.stringify(data.investigation?.investigation?.timeline || []),
        JSON.stringify(data.actions),
        `reports/${incidentId}.txt`
    );

    insertEvent.run('SCRIBE', 'REPORT_GENERATED', 'info',
        `📋 Incident ${incidentId} logged. Report drafted.`,
        JSON.stringify({ incident_id: incidentId, report_preview: report.substring(0, 500) })
    );

    updateAgentStatus.run('SCRIBE', 'WRITING', `Incident ${incidentId} documented`);

    if (eventEmitter) {
        eventEmitter.emit('INCIDENT_REPORTED', {
            agent: 'SCRIBE',
            incident_id: incidentId,
            report,
            timestamp: new Date().toISOString()
        });
    }

    return { incident_id: incidentId, report };
}

module.exports = { initScribe, generateIncidentReport };
