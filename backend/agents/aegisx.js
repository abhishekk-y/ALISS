const { insertEvent, insertAlert, updateAgentStatus } = require('../db');
const { queryOllamaVision } = require('../ai');
const fs = require('fs');
const path = require('path');

// Ensure captures directory exists
const capturesDir = path.join(__dirname, '../captures');
if (!fs.existsSync(capturesDir)) {
    fs.mkdirSync(capturesDir, { recursive: true });
}

// Aegis-X: Physical-Cyber Bridge Agent
// Uses VLM analysis of camera feeds + CTI correlation for unified defense

const AEGISX_STATES = {
    MONITORING: 'MONITORING',
    CORRELATING: 'CORRELATING',
    LOCKDOWN: 'LOCKDOWN',
    ALERT: 'ALERT'
};

let eventEmitter = null;
let currentState = AEGISX_STATES.MONITORING;
let correlationLog = [];
let physicalStatus = {
    gates: 'OPEN',
    cameras: 4,
    camerasOnline: 4,
    zones: [
        { id: 'Z1', name: 'PERIMETER GATE', status: 'SECURE', access: 'RESTRICTED' },
        { id: 'Z2', name: 'MAIN ENTRANCE', status: 'SECURE', access: 'OPEN' },
        { id: 'Z3', name: 'DATA CENTER', status: 'SECURE', access: 'RESTRICTED' },
        { id: 'Z4', name: 'NETWORK CLOSET', status: 'SECURE', access: 'RESTRICTED' }
    ],
    lastScan: null,
    vlmStatus: 'ACTIVE',
    personsDetected: 0,
    anomalies: []
};

let latestVlmResults = {
    personsDetected: 0,
    anomalies: [],
    camerasAnalyzed: 4,
    processingTime: '0ms',
    timestamp: new Date().toISOString()
};
let isProcessingFrame = false;

function initAegisX(emitter) {
    eventEmitter = emitter;
    updateAgentStatus.run('AEGIS-X', 'MONITORING', 'VLM + CTI correlation active');
    console.log('[AEGIS-X] 👁️ Agent online — MONITORING mode (VLM + CTI)');

    // Listen for threat events to trigger physical lockdown
    emitter.on('THREAT_DETECTED', (data) => {
        // Only lockdown on extreme confirmed threats (score > 9.5)
        if (data.risk_score > 9.5) {
            triggerCorrelation(data, 'CYBER_THREAT');
        }
    });

    emitter.on('INVESTIGATION_COMPLETE', (data) => {
        // Don't auto-lockdown on investigation — require manual trigger
        if (data.investigation?.severity === 'CRITICAL') {
            insertAlert.run('critical', '⚠️ [AEGIS-X] CRITICAL investigation complete — lockdown available if needed');
        }
    });
}

function runAegisXScan(scanData, ctiCorrelations) {
    currentState = AEGISX_STATES.MONITORING;
    physicalStatus.lastScan = new Date().toISOString();

    // Use latest real VLM analysis
    const vlmResults = latestVlmResults;

    // Process CTI correlations
    if (ctiCorrelations && ctiCorrelations.length > 0) {
        currentState = AEGISX_STATES.CORRELATING;
        updateAgentStatus.run('AEGIS-X', 'CORRELATING',
            `${ctiCorrelations.length} CTI matches found`);

        for (const corr of ctiCorrelations) {
            correlationLog.push({
                ...corr,
                timestamp: new Date().toISOString(),
                physical_zone: 'ALL'
            });

            insertEvent.run('AEGIS-X', 'CTI_CORRELATION', corr.severity.toLowerCase(),
                `[AEGIS-X] CORRELATION: ${corr.message} — Source: ${corr.source}`,
                JSON.stringify(corr)
            );

            if (corr.severity === 'CRITICAL') {
                insertAlert.run('critical',
                    `👁️ [AEGIS-X] CORRELATION: ${corr.message}. EVALUATING PHYSICAL LOCKDOWN.`
                );
            }
        }
    }

    // Check for physical anomalies from VLM
    if (vlmResults.anomalies.length > 0) {
        currentState = AEGISX_STATES.ALERT;
        for (const anomaly of vlmResults.anomalies) {
            insertEvent.run('AEGIS-X', 'VLM_ALERT', anomaly.severity,
                `[AEGIS-X] VLM: ${anomaly.message} — Zone: ${anomaly.zone}`,
                JSON.stringify(anomaly)
            );
        }
    }

    physicalStatus.personsDetected = vlmResults.personsDetected;
    physicalStatus.anomalies = vlmResults.anomalies;

    if (ctiCorrelations?.length > 3 && vlmResults.anomalies.length > 1) {
        triggerCorrelation({
            cyber: ctiCorrelations,
            physical: vlmResults.anomalies,
            risk_score: 9
        }, 'DUAL_THREAT');
    }

    updateAgentStatus.run('AEGIS-X', currentState,
        `VLM: ${vlmResults.personsDetected} persons | CTI: ${ctiCorrelations?.length || 0} matches`);

    return {
        state: currentState,
        physical: physicalStatus,
        vlm: vlmResults,
        correlations: ctiCorrelations || [],
        correlationLog: correlationLog.slice(-20)
    };
}

async function processVlmFrame(base64Image) {
    if (isProcessingFrame) return; // Drop frame if currently busy analyzing
    isProcessingFrame = true;

    physicalStatus.vlmStatus = 'ANALYZING';
    if (eventEmitter) eventEmitter.emit('AEGISX_STATUS', { vlmStatus: 'ANALYZING' });

    try {
        const startTime = Date.now();
        const prompt = `You are the AEGIS-X perimeter security vision AI. You are analyzing a live feed from a high-security entry GATE.
Analyze this frame and output ONLY valid JSON in this exact format, with NO markdown or text:
{
    "persons_detected": <integer>,
    "vehicles_detected": <integer>,
    "anomalies": [
        { "type": "UNRECOGNIZED_VEHICLE" | "TAILGATING" | "FENCE_CLIMBING" | "WEAPON_DETECTED" | "SUSPICIOUS_LOITERING", "severity": "warning"|"critical", "message": "<describe object/action clearly>", "confidence": <integer 0-100> }
    ]
}
If the scene looks clear and normal, return an empty array for anomalies.`;

        let parsed = { persons_detected: 0, vehicles_detected: 0, anomalies: [] };

        try {
            // Real VLM analysis via Ollama LLaVA
            const responseText = await queryOllamaVision(prompt, base64Image);
            const match = responseText.match(/\{[\s\S]*\}/);
            if (match) {
                const raw = JSON.parse(match[0]);
                parsed.persons_detected = parseInt(raw.persons_detected) || 0;
                parsed.vehicles_detected = parseInt(raw.vehicles_detected) || 0;
                parsed.anomalies = Array.isArray(raw.anomalies) ? raw.anomalies : [];
            }
        } catch (e) {
            console.error('[AEGIS-X] VLM unavailable:', e.message);
            // No fake data — report honest status when VLM is offline
            physicalStatus.vlmStatus = 'OFFLINE';
        }

        latestVlmResults = {
            personsDetected: parsed.persons_detected || 0,
            vehiclesDetected: parsed.vehicles_detected || 0,
            anomalies: (parsed.anomalies || []).map(a => ({
                ...a,
                zone: 'PERIMETER GATE', // Updated camera designation
                timestamp: new Date().toISOString()
            })),
            camerasAnalyzed: physicalStatus.camerasOnline,
            processingTime: `${Date.now() - startTime}ms`,
            timestamp: new Date().toISOString()
        };

        // Save image to disk if anomaly detected
        if (latestVlmResults.anomalies.length > 0) {
            try {
                const base64Data = base64Image.replace(/^data:image\/\w+;base64,/, "");
                const filename = `anomaly_${Date.now()}.jpg`;
                const filepath = path.join(capturesDir, filename);
                fs.writeFileSync(filepath, Buffer.from(base64Data, 'base64'));

                // Add imageUrl to anomaly object so frontend can display it
                latestVlmResults.anomalies.forEach(a => {
                    a.imageUrl = `/captures/${filename}`;
                });

                console.log(`[AEGIS-X] 📸 Captured anomaly and saved to ${filename}`);
            } catch (err) {
                console.error('[AEGIS-X] Failed to save anomaly image:', err.message);
            }
        }

        physicalStatus.vlmStatus = latestVlmResults.anomalies.length > 0 ? 'ALERT' : 'ACTIVE';

    } catch (e) {
        console.error('[AEGIS-X] VLM Frame error:', e.message);
        physicalStatus.vlmStatus = 'ERROR';
    } finally {
        isProcessingFrame = false;
        if (eventEmitter) eventEmitter.emit('AEGISX_STATUS', { vlmStatus: physicalStatus.vlmStatus });
    }
}

function triggerCorrelation(data, type) {
    const msg = type === 'DUAL_THREAT'
        ? `🔴 DUAL THREAT: Cyber + Physical anomaly detected simultaneously.Initiating lockdown.`
        : `⚠️ CYBER→PHYSICAL: High - risk cyber threat correlated — evaluating physical posture.`;

    insertAlert.run('critical', `👁️[AEGIS - X] ${msg} `);
    insertEvent.run('AEGIS-X', 'CORRELATION_ALERT', 'critical', msg, JSON.stringify(data));

    if (type === 'DUAL_THREAT' && data.risk_score && data.risk_score > 9.5) {
        triggerLockdown(msg);
    }
}

function triggerLockdown(reason) {
    currentState = AEGISX_STATES.LOCKDOWN;
    physicalStatus.gates = 'LOCKED';
    physicalStatus.zones = physicalStatus.zones.map(z => ({
        ...z,
        status: z.access === 'RESTRICTED' ? 'LOCKED' : 'MONITORED',
    }));

    updateAgentStatus.run('AEGIS-X', 'LOCKDOWN', `Physical gates LOCKED — ${reason.substring(0, 60)} `);
    insertAlert.run('critical', `🔒[AEGIS - X] PHYSICAL LOCKDOWN INITIATED — All restricted zones sealed.`);
    insertEvent.run('AEGIS-X', 'LOCKDOWN', 'critical',
        `Physical lockdown: ${reason} `,
        JSON.stringify(physicalStatus)
    );

    if (eventEmitter) {
        eventEmitter.emit('PHYSICAL_LOCKDOWN', {
            agent: 'AEGIS-X',
            reason,
            physical: physicalStatus,
            timestamp: new Date().toISOString()
        });
    }
}

function resetLockdown() {
    currentState = AEGISX_STATES.MONITORING;
    physicalStatus.gates = 'OPEN';
    physicalStatus.zones = physicalStatus.zones.map(z => ({
        ...z,
        status: 'SECURE'
    }));
    updateAgentStatus.run('AEGIS-X', 'MONITORING', 'Lockdown lifted — resuming normal monitoring');
    return physicalStatus;
}

function getPhysicalStatus() {
    return { ...physicalStatus, personsDetected: latestVlmResults.personsDetected, anomalies: latestVlmResults.anomalies, state: currentState, correlationLog: correlationLog.slice(-10) };
}

module.exports = { initAegisX, runAegisXScan, processVlmFrame, triggerLockdown, resetLockdown, getPhysicalStatus };
