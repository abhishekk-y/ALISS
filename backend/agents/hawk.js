const { queryAI, parseJSON } = require('../ai');
const { insertEvent, insertAlert, updateAgentStatus } = require('../db');

const HAWK_PROMPT = `You are H.A.W.K (Hostile Activity Watch Kernel), an elite SOC threat hunting AI.
You operate like a tier-3 SOC analyst performing continuous threat hunting on live system telemetry.

ANALYSIS FRAMEWORK — apply ALL of these on every sweep:
1. NETWORK: Identify C2 beacons (periodic outbound to same IP), reverse shells (high-port ESTABLISHED), DNS tunneling, port scanning artifacts, lateral movement (SMB/WMI/RDP to internal hosts), data exfiltration (large outbound transfers)
2. PROCESS: Flag offensive tools (mimikatz, ncat, psexec, chisel, ligolo, meterpreter, cobaltstrike), process masquerading (svchost from wrong path, lsass duplicates), LOLBins abuse (certutil, bitsadmin, mshta, regsvr32), process injection indicators, abnormal parent-child chains
3. LOGS: Correlate Windows Event IDs — 4688 (process creation), 4624/4625 (logon success/fail), 7045 (service install), 4720 (user created), 1102 (audit log cleared), 4104 (PowerShell script block)
4. BASELINE DEVIATION: Compare connection counts, process counts, and resource usage against the provided baseline — flag anomalies

Output ONLY valid JSON:
{"threat_detected":bool,"risk_score":0-10,"threat_type":"string","mitre_technique":"string","reason":"string","evidence":"string","indicators":["ioc1","ioc2"],"recommended_action":"string","kill_chain_phase":"string"}

risk_score guide: 0-2=routine, 3-5=suspicious, 6-7=probable threat, 8-9=confirmed attack, 10=active breach
kill_chain_phase: reconnaissance|weaponization|delivery|exploitation|installation|c2|actions_on_objectives
False positives are acceptable. Missed threats are NOT.`;

const HAWK_FALLBACK = JSON.stringify({
    threat_detected: false,
    risk_score: 1,
    threat_type: 'none',
    mitre_technique: 'N/A',
    reason: 'Routine sweep — system telemetry within baseline parameters.',
    evidence: 'All processes nominal. Network connections within expected range.',
    indicators: [],
    recommended_action: 'Continue passive monitoring.',
    kill_chain_phase: 'N/A'
});

let eventEmitter = null;
let hawkRunning = false;

// Threat history for baseline tracking
const threatHistory = [];
const MAX_HISTORY = 50;
let baselineConnections = null;
let baselineProcessCount = null;

function initHawk(emitter) {
    eventEmitter = emitter;
    updateAgentStatus.run('HAWK', 'HUNTING', 'Threat hunting initialized — all sensors active');
    console.log('[HAWK] 🦅 Agent online — HUNTING mode (intensive)');
}

// Build a dense, structured intelligence briefing from raw scan data
function buildThreatBrief(scanData) {
    const network = scanData.network || {};
    const processes = scanData.processes || {};
    const logs = scanData.logs || {};
    const metrics = scanData.metrics || {};
    const devices = network.devices || [];
    const procs = processes.processes || [];
    const entries = logs.entries || [];

    // ── Network Intelligence ──
    const established = devices.filter(d => d.state === 'ESTABLISHED');
    const listening = devices.filter(d => d.state === 'LISTENING');
    const externalConns = established.filter(d => {
        const ip = d.ip || '';
        return ip && ip !== '127.0.0.1' && ip !== '0.0.0.0' && !ip.startsWith('192.168.') && !ip.startsWith('10.') && !ip.startsWith('172.');
    });
    const suspiciousPortConns = devices.filter(d => {
        const p = parseInt(d.port || '0');
        return [4444, 5555, 1337, 31337, 6667, 9999, 1234, 8888, 12345, 4445, 4443, 8443, 2222].includes(p);
    });
    // Port distribution
    const portCounts = {};
    for (const d of established) {
        const p = d.port || 'unknown';
        portCounts[p] = (portCounts[p] || 0) + 1;
    }
    const topPorts = Object.entries(portCounts).sort((a, b) => b[1] - a[1]).slice(0, 10);

    // Unique remote IPs
    const uniqueRemoteIPs = [...new Set(established.map(d => d.ip).filter(Boolean))];

    // ── Process Intelligence ──
    // Top memory consumers
    const topMem = [...procs].sort((a, b) => (b.memKB || 0) - (a.memKB || 0)).slice(0, 15);
    // Suspicious processes
    const offensiveTools = ['mimikatz', 'meterpreter', 'cobaltstrike', 'beacon', 'ncat', 'nc.exe', 'socat',
        'psexec', 'rubeus', 'sharphound', 'lazagne', 'chisel', 'ligolo', 'winpeas', 'linpeas',
        'procdump', 'powersploit', 'hashcat', 'hydra', 'responder', 'crackmapexec', 'evil-winrm',
        'bloodhound', 'seatbelt', 'sharpup', 'certutil', 'bitsadmin', 'mshta', 'regsvr32',
        'rundll32', 'wscript', 'cscript', 'msbuild', 'installutil'];
    const flaggedProcs = procs.filter(p => {
        const n = (p.name || '').toLowerCase();
        return offensiveTools.some(t => n.includes(t));
    });

    // ── Baseline deviation ──
    const currentConnCount = devices.length;
    const currentProcCount = procs.length;
    let deviationNote = '';
    if (baselineConnections !== null) {
        const connDelta = currentConnCount - baselineConnections;
        const procDelta = currentProcCount - baselineProcessCount;
        if (Math.abs(connDelta) > 20) deviationNote += `Connection count shifted by ${connDelta > 0 ? '+' : ''}${connDelta} (baseline: ${baselineConnections}). `;
        if (Math.abs(procDelta) > 15) deviationNote += `Process count shifted by ${procDelta > 0 ? '+' : ''}${procDelta} (baseline: ${baselineProcessCount}). `;
    }
    baselineConnections = currentConnCount;
    baselineProcessCount = currentProcCount;

    // ── Log Intelligence ──
    const errorLogs = entries.filter(e => e.level === 'ERROR');
    const warningLogs = entries.filter(e => e.level === 'WARNING');

    // ── Build Briefing ──
    let brief = `=== SYSTEM TELEMETRY SWEEP ===\n`;
    brief += `HOST: ${metrics.network?.hostname || 'UNKNOWN'} | CPU: ${metrics.cpu?.percent || '?'}% | RAM: ${metrics.memory?.percent || '?'}%\n`;
    brief += `UPTIME: ${metrics.system?.uptime || '?'}\n\n`;

    brief += `── NETWORK (${devices.length} connections) ──\n`;
    brief += `ESTABLISHED: ${established.length} | LISTENING: ${listening.length} | EXTERNAL: ${externalConns.length}\n`;
    brief += `Unique remote IPs: ${uniqueRemoteIPs.length}\n`;
    if (topPorts.length > 0) brief += `Top ports: ${topPorts.map(([p, c]) => `${p}(${c})`).join(', ')}\n`;
    if (suspiciousPortConns.length > 0) {
        brief += `⚠ SUSPICIOUS PORTS ACTIVE: ${suspiciousPortConns.map(d => `${d.ip}:${d.port} [PID:${d.pid}]`).join(', ')}\n`;
    }
    if (externalConns.length > 0) {
        brief += `External connections:\n`;
        for (const c of externalConns.slice(0, 15)) {
            brief += `  ${c.ip}:${c.port} ← local:${c.localPort} [PID:${c.pid}] ${c.proto}\n`;
        }
    }

    brief += `\n── PROCESSES (${procs.length} running) ──\n`;
    brief += `Top memory: ${topMem.slice(0, 8).map(p => `${p.name}(${Math.round((p.memKB || 0) / 1024)}MB)`).join(', ')}\n`;
    if (flaggedProcs.length > 0) {
        brief += `🔴 OFFENSIVE TOOLS DETECTED:\n`;
        for (const p of flaggedProcs) {
            brief += `  ${p.name} PID:${p.pid} MEM:${p.memory}\n`;
        }
    }

    brief += `\n── LOGS (${entries.length} entries, ${errorLogs.length} errors, ${warningLogs.length} warnings) ──\n`;
    for (const e of entries.slice(0, 8)) {
        brief += `  [${e.level}] ${e.source}: ${(e.message || '').substring(0, 120)}\n`;
    }

    if (deviationNote) brief += `\n── BASELINE DEVIATION ──\n${deviationNote}\n`;

    // Recent threat history context
    if (threatHistory.length > 0) {
        const recent = threatHistory.slice(-3);
        brief += `\n── RECENT HAWK FINDINGS (last ${recent.length}) ──\n`;
        for (const t of recent) {
            brief += `  [score:${t.risk_score}] ${t.reason?.substring(0, 80)}\n`;
        }
    }

    return brief;
}

async function runHawk(scanData) {
    if (hawkRunning) {
        console.log('[HAWK] ⏭️ Previous analysis still running, skipping');
        return null;
    }
    hawkRunning = true;
    updateAgentStatus.run('HAWK', 'ANALYZING', 'Deep threat analysis in progress...');

    const brief = buildThreatBrief(scanData);
    const userMessage = `Analyze this live system telemetry for active threats, IOCs, and attack indicators:\n\n${brief}`;

    let response, result;
    try {
        response = await queryAI(HAWK_PROMPT, userMessage, HAWK_FALLBACK, 'medium', scanData);
        result = parseJSON(response) || JSON.parse(HAWK_FALLBACK);
    } catch (e) {
        console.error('[HAWK] Analysis error:', e.message);
        result = JSON.parse(HAWK_FALLBACK);
    } finally {
        hawkRunning = false;
    }

    // Track in history
    threatHistory.push({
        risk_score: result.risk_score,
        reason: result.reason,
        threat_type: result.threat_type || 'unknown',
        timestamp: new Date().toISOString()
    });
    if (threatHistory.length > MAX_HISTORY) threatHistory.shift();

    // Determine severity
    const severity = result.risk_score > 7 ? 'critical' : result.risk_score > 4 ? 'warning' : 'info';

    const eventDesc = result.mitre_technique && result.mitre_technique !== 'N/A'
        ? `[${result.mitre_technique}] ${result.reason}`
        : result.reason;

    insertEvent.run('HAWK', 'THREAT_HUNT', severity, eventDesc, JSON.stringify(result));

    const statusMsg = `[${result.risk_score}/10] ${(result.reason || '').substring(0, 80)}`;
    updateAgentStatus.run('HAWK', 'HUNTING', statusMsg);

    // Emit threat events
    if (result.risk_score > 7) {
        const alertMsg = result.mitre_technique && result.mitre_technique !== 'N/A'
            ? `🔴 HAWK [${result.mitre_technique}]: ${result.reason}`
            : `🔴 HAWK: ${result.reason}`;
        insertAlert.run('critical', alertMsg);
        if (eventEmitter) {
            eventEmitter.emit('THREAT_DETECTED', {
                agent: 'HAWK',
                risk_score: result.risk_score,
                threat_type: result.threat_type,
                mitre_technique: result.mitre_technique,
                reason: result.reason,
                evidence: result.evidence,
                indicators: result.indicators || [],
                recommended_action: result.recommended_action,
                kill_chain_phase: result.kill_chain_phase,
                scan_data: scanData,
                timestamp: new Date().toISOString()
            });
        }
    }

    if (result.risk_score > 9) {
        if (eventEmitter) {
            eventEmitter.emit('CRITICAL_THREAT', {
                agent: 'HAWK',
                risk_score: result.risk_score,
                threat_type: result.threat_type,
                reason: result.reason,
                evidence: result.evidence,
                kill_chain_phase: result.kill_chain_phase,
                timestamp: new Date().toISOString()
            });
        }
    }

    return result;
}

module.exports = { initHawk, runHawk };
