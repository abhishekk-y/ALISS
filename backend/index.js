require('dotenv').config();

// Prevent process crash on unhandled errors
process.on('uncaughtException', (err) => {
    console.error('[FATAL] Uncaught exception:', err.message);
});
process.on('unhandledRejection', (err) => {
    console.error('[WARN] Unhandled rejection:', err?.message || err);
});

const express = require('express');
const http = require('http');
const { WebSocketServer } = require('ws');
const cors = require('cors');
const path = require('path');
const fs = require('fs');
const { EventEmitter } = require('events');
const {
    insertEvent, insertAlert, updateAgentStatus,
    getRecentEvents, getActiveAlerts, getAllAgentStatus,
    getRecentIncidents
} = require('./db');
const { getAllScanData, getSystemMetrics, getCTIFeed, correlateWithCTI } = require('./scanner');
const { queryAI } = require('./ai');
const { runRealTimeAnalysis, getTopThreats, getThreatAssessment } = require('./realTimeAnalyzer');
const { initHawk, runHawk } = require('./agents/hawk');
const { initIris } = require('./agents/iris');
const { initAegis, executeAction } = require('./agents/aegis');
const { initScribe } = require('./agents/scribe');
const { initAegisX, runAegisXScan, getPhysicalStatus, resetLockdown } = require('./agents/aegisx');
const { initVulanner, analyzeVulnerabilities, getVulnerabilityReport } = require('./agents/vulanner');
const { initCompliant, runComplianceAudit, generateComplianceReport } = require('./agents/compliant');
const { initToolmaster, executeToolWorkflow, executeTool, getToolStatus, listWorkflows } = require('./agents/toolmaster');
const { getAvailableDrives, getPaths, executeFullWipe, generateWipeXCertificate, scanCustomPath, wipeDirectory } = require('./wipex');
const { runTool, runCategory, getToolManifest, runAllTools } = require('./pentest');
const { executeTool: executeExtTool, getToolInfo, checkToolAvailability } = require('./externalTools');
const { logger, logDecision, logToolExecution, logEvent, getRecentEvents: getLoggedEvents, getEventsByType, getToolStats, getAuditTrail, exportLogs } = require('./aiLogger');

const app = express();
const server = http.createServer(app);
const wss = new WebSocketServer({ server });
const agentBus = new EventEmitter();

const PORT = process.env.PORT || 3001;

// Middleware
app.use(cors());
app.use(express.json());
app.use('/reports', express.static(path.join(__dirname, 'reports')));
app.use('/captures', express.static(path.join(__dirname, 'captures')));

// ── WebSocket ──────────────────────────────────────────
const clients = new Set();

wss.on('connection', (ws) => {
    clients.add(ws);
    console.log(`[WS] Client connected (${clients.size} total)`);

    // Send initial state
    ws.send(JSON.stringify({
        type: 'init',
        data: {
            events: getRecentEvents.all(100),
            alerts: getActiveAlerts.all(50),
            agents: getAllAgentStatus.all(),
            incidents: getRecentIncidents.all(10),
            cti: getCTIFeed(),
            physical: getPhysicalStatus(),
            metrics: getSystemMetrics()
        }
    }));

    ws.on('message', async (message) => {
        try {
            const data = JSON.parse(message);
            if (data.type === 'VLM_FRAME' && data.image) {
                const { processVlmFrame } = require('./agents/aegisx');
                // Don't await, let it process in background
                processVlmFrame(data.image).catch(err => {
                    console.error('[WS] VLM Processing error:', err.message);
                });
            }
        } catch (e) {
            console.error('[WS] Invalid incoming message:', e.message);
        }
    });

    ws.on('close', () => {
        clients.delete(ws);
        console.log(`[WS] Client disconnected (${clients.size} total)`);
    });
});

function broadcast(message) {
    const payload = JSON.stringify(message);
    for (const client of clients) {
        if (client.readyState === 1) {
            client.send(payload);
        }
    }
}

// Forward agent bus events to WebSocket
agentBus.on('THREAT_DETECTED', (data) => {
    broadcast({ type: 'threat_detected', data });
});

agentBus.on('INVESTIGATION_COMPLETE', (data) => {
    broadcast({ type: 'investigation', data: data.investigation });
});

agentBus.on('ACTIONS_RECOMMENDED', (data) => {
    broadcast({ type: 'actions', data: data.actions });
});

agentBus.on('INCIDENT_REPORTED', (data) => {
    broadcast({ type: 'incident_report', data });
});

agentBus.on('PHYSICAL_LOCKDOWN', (data) => {
    broadcast({ type: 'physical_lockdown', data });
});

// ── Initialize Agents ──────────────────────────────────
initHawk(agentBus);
initIris(agentBus);
initAegis(agentBus);
initScribe(agentBus);
initAegisX(agentBus);
initVulanner(agentBus);
initCompliant(agentBus);
initToolmaster(agentBus);

// ── AUTO-EXECUTE TOOLS ON THREAT DETECTION ──────────────
async function autoExecuteThreatscanTools(alert, bus) {
    try {
        const toolsToRun = [];
        const alertMsg = alert.message?.toLowerCase() || '';

        // Determine which tools to run based on threat type (IDs match externalTools.js keys)
        if (alertMsg.includes('port') || alertMsg.includes('network') || alertMsg.includes('ip ') || alertMsg.includes('connection')) {
            toolsToRun.push({ id: 'nmap_basic', params: { target: '192.168.1.0/24' } });
        }
        if (alertMsg.includes('sql') || alertMsg.includes('injection') || alertMsg.includes('database')) {
            toolsToRun.push({ id: 'sqlmap_basic', params: { url: 'http://localhost' } });
        }
        if (alertMsg.includes('password') || alertMsg.includes('credential') || alertMsg.includes('auth') || alertMsg.includes('brute')) {
            toolsToRun.push({ id: 'hydra_http', params: { target: 'localhost', username: 'admin', wordlist: '/usr/share/wordlists/rockyou.txt' } });
        }
        if (alertMsg.includes('exploit') || alertMsg.includes('vulnerability') || alertMsg.includes('cve')) {
            toolsToRun.push({ id: 'searchsploit', params: { query: 'windows' } });
        }
        if (alertMsg.includes('web') || alertMsg.includes('http') || alertMsg.includes('api')) {
            toolsToRun.push({ id: 'nikto_scan', params: { url: 'http://localhost' } });
        }
        if (alertMsg.includes('wireless') || alertMsg.includes('wifi')) {
            toolsToRun.push({ id: 'airmon_check', params: {} });
        }

        // Execute selected tools
        for (const tool of toolsToRun) {
            try {
                const startTime = new Date();
                logDecision('TOOLMASTER', `Auto-executing ${tool.id} due to: ${alert.message}`, `Threat severity: ${alert.severity}`, 0.95);
                const result = await executeExtTool(tool.id, tool.params);
                const endTime = new Date();

                logToolExecution(
                    tool.id,
                    tool.id.toUpperCase(),
                    'Network Reconnaissance',
                    JSON.stringify(tool.params),
                    result?.status || 'completed',
                    result?.output || result?.toString()
                );

                broadcast({
                    type: 'tool_executed',
                    data: {
                        tool: tool.id,
                        status: result?.status || 'completed',
                        timestamp: startTime,
                        duration: endTime - startTime,
                        triggered_by: alert.message
                    }
                });
            } catch (toolErr) {
                console.error(`[TOOLMASTER] Error executing ${tool.id}:`, toolErr.message);
                logEvent('TOOL_EXECUTION_ERROR', `Failed to execute ${tool.id}: ${toolErr.message}`, { tool: tool.id, alert }, 'warning');
            }
        }
    } catch (err) {
        console.error('[TOOLMASTER] Error in auto-tool-execution:', err.message);
    }
}

// ── Scanner Loop — 3 second intervals ──────────────────
let latestScanData = {};
let scanCount = 0;

// Fast metrics broadcast (every 2 seconds)
setInterval(() => {
    const metrics = getSystemMetrics();
    broadcast({ type: 'metrics', data: metrics });
}, 2000);

// Full scan cycle (every 5 seconds)
async function runScanCycle() {
    try {
        scanCount++;
        latestScanData = await getAllScanData();

        // Broadcast scan data to frontend
        broadcast({ type: 'scan_network', data: latestScanData.network });
        broadcast({ type: 'scan_processes', data: latestScanData.processes });
        broadcast({ type: 'scan_logs', data: latestScanData.logs });
        broadcast({ type: 'metrics', data: latestScanData.metrics });

        // ═══ REAL-TIME THREAT ANALYSIS (Windows system scanning) ═══
        const realThreats = await runRealTimeAnalysis();
        for (const threat of realThreats) {
            // Map real threats to alert severity
            const severity = threat.severity === 'CRITICAL' ? 'critical'
                : threat.severity === 'HIGH' ? 'warning'
                    : 'info';

            // Create alert for each detected real threat
            const message = `[${threat.category}] ${threat.description} (${threat.type})`;
            insertAlert.run(severity, message);
            
            // Log the event with full details
        }

        // CTI correlation
        const ctiCorrelations = correlateWithCTI(latestScanData);
        broadcast({ type: 'cti_correlations', data: ctiCorrelations });

        // Aegis-X physical-cyber analysis
        const aegisXResult = runAegisXScan(latestScanData, ctiCorrelations);
        broadcast({ type: 'aegisx_status', data: aegisXResult });
        broadcast({ type: 'physical_status', data: getPhysicalStatus() });

        // Send real threats + threat assessment to frontend
        const assessment = await getThreatAssessment();
        broadcast({ type: 'real_threats', data: assessment.threats.slice(0, 20) });
        broadcast({ type: 'threat_assessment', data: assessment.assessment });

        // Feed to HAWK for analysis (every 12th cycle = 60s to give Ollama breathing room for chat)
        // Fire-and-forget to avoid blocking the scan cycle
        if (scanCount % 12 === 0) {
            runHawk(latestScanData).catch(err => {
                console.error('[HAWK] Analysis error:', err.message);
            });
        }

        // ═══ AUTO-TRIGGER TOOL EXECUTION ON DETECTED THREATS ═══
        // Fire-and-forget: don't block scan cycle with slow external tools
        const recentAlerts = getActiveAlerts.all(10);
        if (recentAlerts.length > 0 && scanCount % 12 === 0) {
            // Only auto-execute every 60s (12 cycles) to avoid flooding
            const criticalAlerts = recentAlerts.filter(a => a.severity === 'critical');
            if (criticalAlerts.length > 0) {
                // Run in background, don't await
                autoExecuteThreatscanTools(criticalAlerts[0], agentBus).catch(err => {
                    console.error('[TOOLMASTER] Auto-execute error:', err.message);
                });
            }
        }

        // Broadcast updated state
        broadcast({ type: 'agent_statuses', data: getAllAgentStatus.all() });
        broadcast({ type: 'alerts', data: getActiveAlerts.all(50) });
        broadcast({ type: 'events', data: getRecentEvents.all(50) });
        broadcast({ type: 'cti_feed', data: getCTIFeed(latestScanData) });

    } catch (err) {
        console.error('[SCANNER] Error in scan cycle:', err.message);
    }
}

// Run first scan after 2 seconds, then every 5 seconds
setTimeout(runScanCycle, 2000);
setInterval(runScanCycle, 5000);

// ── REST Endpoints ─────────────────────────────────────

app.get('/api/events', (req, res) => {
    const limit = parseInt(req.query.limit) || 100;
    res.json(getRecentEvents.all(limit));
});

app.get('/api/status', (req, res) => {
    res.json(getAllAgentStatus.all());
});

app.get('/api/alerts', (req, res) => {
    const limit = parseInt(req.query.limit) || 50;
    res.json(getActiveAlerts.all(limit));
});

app.get('/api/incidents', (req, res) => {
    const limit = parseInt(req.query.limit) || 10;
    res.json(getRecentIncidents.all(limit));
});

app.get('/api/metrics', (req, res) => {
    res.json(getSystemMetrics());
});

app.get('/api/real-threats', async (req, res) => {
    const limit = parseInt(req.query.limit) || 20;
    res.json(await getTopThreats(limit));
});

app.get('/api/threat-assessment', async (req, res) => {
    res.json(await getThreatAssessment());
});

app.get('/api/cti', (req, res) => {
    res.json(getCTIFeed());
});

app.get('/api/physical', (req, res) => {
    res.json(getPhysicalStatus());
});

app.get('/api/captures', (req, res) => {
    const fs = require('fs');
    const path = require('path');
    const capturesDir = path.join(__dirname, 'captures');
    try {
        if (!fs.existsSync(capturesDir)) {
            return res.json([]);
        }
        const files = fs.readdirSync(capturesDir)
            .filter(f => f.endsWith('.jpg'))
            .map(f => {
                const stat = fs.statSync(path.join(capturesDir, f));
                return {
                    url: `/captures/${f}`,
                    filename: f,
                    timestamp: stat.mtime
                };
            })
            .sort((a, b) => b.timestamp - a.timestamp)
            .slice(0, 50); // Return latest 50
        res.json(files);
    } catch (e) {
        console.error('[API] Error reading captures:', e.message);
        res.status(500).json({ error: 'Failed to read captures dir' });
    }
});

// POST /api/analyze — AI-powered deep security analysis (pentesting level)
app.post('/api/analyze', async (req, res) => {
    try {
        const { type, data } = req.body;
        const metrics = getSystemMetrics();
        const physical = getPhysicalStatus();
        const cti = getCTIFeed();

        let prompt = '';
        let context = '';

        if (type === 'network') {
            const connections = latestScanData.network?.devices || [];
            context = `LIVE NETSTAT DATA (${connections.length} connections):\n${JSON.stringify(connections.slice(0, 50), null, 2)}`;
            prompt = `You are an elite penetration tester and network security analyst performing a LIVE assessment.

SYSTEM: ${metrics.network?.hostname} | ${metrics.system?.platform} ${metrics.system?.arch}
${context}

CTI THREAT DATABASE ACTIVE IOCS: ${JSON.stringify(cti.filter(c => c.active).map(c => c.ioc).slice(0, 10))}

Perform a GOD-LEVEL network security analysis. For each finding, rate severity (CRITICAL/HIGH/MEDIUM/LOW):

1. OPEN PORT ANALYSIS: Identify all listening ports, map them to known services, flag any running on non-standard ports
2. OUTBOUND CONNECTION AUDIT: Flag any connections to unknown external IPs, check for C2 beaconing patterns (regular intervals, suspicious ports)
3. LATERAL MOVEMENT DETECTION: Identify any internal-to-internal connections that could indicate lateral movement (SMB, WMI, RDP, SSH)
4. DNS TUNNELING CHECK: Look for connections to unusual DNS ports or high-frequency DNS queries
5. CTI CORRELATION: Cross-reference all foreign IPs against the active CTI feed
6. RECOMMENDATIONS: Specific firewall rules, ports to close, IPs to block

Format as structured analysis with clear headers. Be specific — use exact IPs, ports, PIDs from the data.`;

        } else if (type === 'process') {
            const procs = latestScanData.processes?.processes || [];
            context = `LIVE PROCESS TABLE (${procs.length} processes):\n${JSON.stringify(procs.slice(0, 40), null, 2)}`;
            prompt = `You are an elite threat hunter and malware analyst performing a LIVE process analysis.

SYSTEM: ${metrics.network?.hostname} | ${metrics.system?.platform}
${context}

Perform a GOD-LEVEL process security analysis:

1. PROCESS LEGITIMACY CHECK: Verify each process is a legitimate Windows process. Flag any name masquerading (e.g., svchost in wrong path, misspelled system processes)
2. MEMORY HOG ANALYSIS: Identify processes consuming excessive memory that could indicate a memory leak or injection
3. THREAD ANOMALIES: Flag processes with unusually high thread counts (potential thread injection)
4. KNOWN MALWARE SIGNATURES: Check process names against known malware/RAT process names (meterpreter, cobalt strike beacon, mimikatz, etc.)
5. PARENT-CHILD RELATIONSHIPS: Flag suspicious process chains (e.g., Word spawning PowerShell, CMD spawning unusual executables)
6. PERSISTENCE MECHANISMS: Identify processes that could be persistence mechanisms (scheduled tasks, services, auto-starts)
7. RECOMMENDATIONS: Processes to kill, services to disable, indicators of compromise

Format as structured analysis. Be extremely specific.`;

        } else {
            prompt = `Perform a comprehensive security assessment of the system. CPU: ${metrics.cpu.percent}%, RAM: ${metrics.memory.percent}%, Disk: ${metrics.disk?.percent}%, ${latestScanData.network?.devices?.length || 0} network connections, ${latestScanData.processes?.count || 0} processes.`;
        }

        const fallback = `[ALISS CORE — AUTOMATED ANALYSIS]\n\n⚡ AI model loading... Analysis will be available once Ollama (mistral) is online.\n\nPRELIMINARY STATIC ANALYSIS:\n• ${latestScanData.network?.devices?.length || 0} active network connections detected\n• ${latestScanData.processes?.count || 0} running processes\n• CPU: ${metrics.cpu.percent}% | RAM: ${metrics.memory.percent}%\n• Physical: ${physical.gates} | VLM: ${physical.vlmStatus}\n\nTo enable full AI pentesting analysis:\n1. Ensure Ollama is running: ollama serve\n2. Pull the model: ollama pull mistral\n3. Click Analyze again`;

        const response = await queryAI(prompt, context || 'Analyze the system', fallback, true); // True forces deep Mistral model

        res.json({
            analysis: response,
            type,
            timestamp: new Date().toISOString(),
            system: {
                hostname: metrics.network?.hostname,
                cpu: metrics.cpu.percent,
                ram: metrics.memory.percent,
                connections: latestScanData.network?.devices?.length || 0,
                processes: latestScanData.processes?.count || 0
            }
        });
    } catch (err) {
        console.error('[ANALYZE] Error:', err.message);
        res.status(500).json({ error: err.message });
    }
});

// ── PENTEST TOOLKIT API ────────────────────────────────
app.get('/api/pentest/tools', (req, res) => {
    res.json(getToolManifest());
});

app.get('/api/pentest/run/:toolId', (req, res) => {
    const result = runTool(req.params.toolId);
    res.json(result);
});

app.get('/api/pentest/category/:category', (req, res) => {
    const results = runCategory(req.params.category.toUpperCase());
    res.json(results);
});

app.post('/api/pentest/scan', async (req, res) => {
    const { tools: toolIds } = req.body;
    if (toolIds && Array.isArray(toolIds)) {
        const results = toolIds.map(id => runTool(id));
        res.json(results);
    } else {
        // Run all — this is slow (30s+)
        const results = runAllTools();
        res.json(results);
    }
});

// ── EXTERNAL PENTESTING TOOLS API ─────────────────────
app.get('/api/external-tools', (req, res) => {
    res.json(getToolInfo());
});

app.get('/api/external-tools/check', (req, res) => {
    res.json(checkToolAvailability());
});

app.post('/api/external-tools/run', async (req, res) => {
    const { toolId, params } = req.body;
    if (!toolId) {
        return res.status(400).json({ error: 'toolId required' });
    }
    try {
        const result = await executeExtTool(toolId, params || {});

        // Log tool execution
        const toolName = (getToolInfo().find(t => t.id === toolId) || {}).name || toolId;
        logToolExecution(toolId, toolName, result.category || 'UNKNOWN', params, result.status, result);

        res.json(result);
    } catch (e) {
        logToolExecution(toolId, toolId, 'UNKNOWN', params, 'ERROR', { error: e.message });
        res.status(500).json({ error: e.message });
    }
});

// ── AI DECISION LOGGING & AUDIT TRAIL API ─────────────────
app.get('/api/logs/events', (req, res) => {
    const limit = parseInt(req.query.limit) || 50;
    const offset = parseInt(req.query.offset) || 0;
    res.json(getLoggedEvents(limit, offset));
});

app.get('/api/logs/decisions', (req, res) => {
    res.json(logger.decisions.sort((a, b) => new Date(b.timestamp) - new Date(a.timestamp)).slice(0, 100));
});

app.get('/api/logs/tool-executions', (req, res) => {
    res.json(logger.toolExecutions.sort((a, b) => new Date(b.timestamp) - new Date(a.timestamp)).slice(0, 100));
});

app.get('/api/logs/audit-trail', (req, res) => {
    const limit = parseInt(req.query.limit) || 100;
    res.json(getAuditTrail(limit));
});

app.get('/api/logs/tool-stats', (req, res) => {
    res.json(getToolStats());
});

app.get('/api/logs/export', (req, res) => {
    const logs = exportLogs();
    res.json(logs);
});

app.post('/api/logs/event', (req, res) => {
    const { type, description, data, severity } = req.body;
    if (!type || !description) {
        return res.status(400).json({ error: 'type and description required' });
    }
    const entry = logEvent(type, description, data || {}, severity || 'INFO');
    broadcast({ type: 'event_logged', data: entry });
    res.json(entry);
});

app.post('/api/logs/decision', (req, res) => {
    const { agent, decision, reasoning, confidence } = req.body;
    if (!agent || !decision) {
        return res.status(400).json({ error: 'agent and decision required' });
    }
    const entry = logDecision(agent, decision, reasoning || '', confidence || 0);
    broadcast({ type: 'decision_logged', data: entry });
    res.json(entry);
});

// POST chat — ALISS Core AI chat with live system context
app.post('/api/chat', async (req, res) => {
    try {
        const { message } = req.body;

        const activeAlerts = getActiveAlerts.all(10);
        const recentEvents = getRecentEvents.all(15);
        const agentStatuses = getAllAgentStatus.all();
        const metrics = getSystemMetrics();
        const physical = getPhysicalStatus();
        const topConnections = latestScanData.network?.devices?.slice(0, 25) || [];
        const topProcesses = latestScanData.processes?.processes?.slice(0, 20) || [];

        const criticalCount = activeAlerts.filter(a => a.severity === 'critical').length;
        const warningCount = activeAlerts.filter(a => a.severity === 'warning').length;
        const threatIndex = Math.min(10, criticalCount * 3 + warningCount);

        const systemContext = `You are ALISS Core, an elite Security Operations Centre AI with LIVE access to system telemetry.
You have real-time visibility into the entire system. Answer using the specific data below. Be precise — cite exact IPs, PIDs, port numbers, and process names from the live data.

═══ SYSTEM STATUS ═══
THREAT LEVEL: ${threatIndex}/10 | HOST: ${metrics.network?.hostname} | OS: ${metrics.system?.platform} ${metrics.system?.arch} ${metrics.system?.release}
CPU: ${metrics.cpu.percent}% (${metrics.cpu.cores} cores, ${metrics.cpu.model}) | RAM: ${metrics.memory.used}/${metrics.memory.total} (${metrics.memory.percent}%) | UPTIME: ${metrics.system?.uptime}

═══ AGENTS ═══
${agentStatuses.map(a => `${a.agent_name}: ${a.status} — ${a.last_action}`).join('\n')}

═══ ACTIVE ALERTS (${activeAlerts.length} total, ${criticalCount} critical) ═══
${activeAlerts.slice(0, 8).map(a => `[${a.severity.toUpperCase()}] ${a.message}`).join('\n') || 'No active alerts'}

═══ RECENT EVENTS ═══
${recentEvents.slice(0, 8).map(e => `[${e.severity}] ${e.agent} — ${e.message}`).join('\n') || 'No recent events'}

═══ LIVE NETWORK (${latestScanData.network?.count || 0} connections) ═══
${topConnections.map(c => `${c.proto} ${c.local} → ${c.foreign} [${c.state}] PID:${c.pid}`).join('\n') || 'No data'}

═══ TOP PROCESSES (${latestScanData.processes?.count || 0} total) ═══
${topProcesses.map(p => `${p.name} PID:${p.pid} MEM:${p.memory} THR:${p.threads}`).join('\n') || 'No data'}

═══ PHYSICAL SECURITY ═══
Gates: ${physical.gates} | VLM: ${physical.vlmStatus} | Persons: ${physical.personsDetected ?? 0} | Zones: ${JSON.stringify(physical.zones || {})}

Answer the analyst's question using the live data above. Be concise but specific. If asked about threats, reference exact alert messages. If asked about processes or network, cite the real data.`;

        // Pass latestScanData so RAG can match against network/process data
        const response = await queryAI(systemContext, message, null, true, latestScanData);

        insertEvent.run('ALISS_CORE', 'CHAT', 'info', `User: ${message.substring(0, 100)}`, JSON.stringify({ query: message, response: response.substring(0, 500) }));

        res.json({ response, threatIndex, timestamp: new Date().toISOString() });
    } catch (err) {
        console.error('[CHAT] Error:', err.message);
        res.status(500).json({ error: err.message });
    }
});

app.post('/api/investigate', async (req, res) => {
    try {
        const { log_text } = req.body;

        const INVESTIGATE_PROMPT = `You are IRIS, a forensic investigator AI.
Analyze the following log/evidence data and reconstruct the attack timeline.
Output ONLY valid JSON:
{"entry_vector": "string", "entry_time": "string", "persistence": "string", "lateral_movement": "string", "intent": "string", "files_at_risk": ["string"], "attacker_ip": "string", "confidence": 0-100, "timeline": [{"time": "string", "event": "string"}], "severity": "CRITICAL|HIGH|MEDIUM|LOW"}`;

        const response = await queryAI(INVESTIGATE_PROMPT, log_text, null, true); // Forensic investigations require deep model
        updateAgentStatus.run('IRIS', 'INVESTIGATING', 'Manual investigation in progress...');
        insertEvent.run('IRIS', 'MANUAL_INVESTIGATION', 'warning', 'Manual investigation triggered by analyst', JSON.stringify({ input: log_text.substring(0, 500) }));

        res.json({ investigation: response, timestamp: new Date().toISOString() });
    } catch (err) {
        console.error('[INVESTIGATE] Error:', err.message);
        res.status(500).json({ error: err.message });
    }
});

app.post('/api/action', async (req, res) => {
    try {
        const { action } = req.body;
        console.log(`[ACTION] Executing: ${action}`);

        const result = await executeAction(action);

        broadcast({
            type: 'event',
            data: {
                agent: 'AEGIS',
                event_type: 'ACTION_EXECUTED',
                severity: 'critical',
                message: `✅ Action executed: ${action} (simulated)`,
                timestamp: new Date().toISOString()
            }
        });

        broadcast({ type: 'agent_statuses', data: getAllAgentStatus.all() });
        res.json(result);
    } catch (err) {
        console.error('[ACTION] Error:', err.message);
        res.status(500).json({ error: err.message });
    }
});

app.post('/api/lockdown', (req, res) => {
    const { action } = req.body;
    if (action === 'reset') {
        const result = resetLockdown();
        broadcast({ type: 'physical_status', data: getPhysicalStatus() });
        broadcast({ type: 'agent_statuses', data: getAllAgentStatus.all() });
        res.json({ status: 'Lockdown lifted', physical: result });
    } else {
        const { triggerLockdown } = require('./agents/aegisx');
        triggerLockdown('Manual lockdown by analyst');
        broadcast({ type: 'physical_status', data: getPhysicalStatus() });
        broadcast({ type: 'agent_statuses', data: getAllAgentStatus.all() });
        res.json({ status: 'Lockdown initiated', physical: getPhysicalStatus() });
    }
});

// ── WIPEX API ENDPOINTS ─────────────────────────────────
app.get('/api/wipex/drives', (req, res) => {
    try {
        res.json(getAvailableDrives());
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.get('/api/wipex/paths', (req, res) => {
    try {
        res.json(getPaths());
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.get('/api/wipex/certificate/:deviceId', (req, res) => {
    try {
        const reportsDir = path.join(__dirname, 'reports');
        const pdfPath = path.join(reportsDir, `WipeX-${req.params.deviceId}.pdf`);
        if (fs.existsSync(pdfPath)) {
            res.setHeader('Content-Type', 'application/pdf');
            res.setHeader('Content-Disposition', `attachment; filename=WipeX-${req.params.deviceId}.pdf`);
            fs.createReadStream(pdfPath).pipe(res);
        } else {
            res.status(404).json({ error: 'Certificate not found' });
        }
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// Scan a custom path to preview contents before wiping
app.post('/api/wipex/scan-path', (req, res) => {
    try {
        const { targetPath } = req.body;
        if (!targetPath || typeof targetPath !== 'string') {
            return res.status(400).json({ error: 'targetPath is required' });
        }
        // Resolve to absolute and validate it's not a critical system root
        const resolved = path.resolve(targetPath);
        const critical = ['C:\\Windows', 'C:\\Program Files', 'C:\\Program Files (x86)', '/bin', '/sbin', '/usr'];
        if (critical.some(c => resolved.toLowerCase().startsWith(c.toLowerCase()))) {
            return res.status(403).json({ error: 'Cannot scan critical system directories' });
        }
        const result = scanCustomPath(resolved);
        res.json(result);
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// Wipe a specific custom path
app.post('/api/wipex/wipe-path', async (req, res) => {
    try {
        const { targetPath, standard, passes } = req.body;
        if (!targetPath || typeof targetPath !== 'string') {
            return res.status(400).json({ error: 'targetPath is required' });
        }
        const resolved = path.resolve(targetPath);
        const critical = ['C:\\Windows', 'C:\\Program Files', 'C:\\Program Files (x86)', '/bin', '/sbin', '/usr'];
        if (critical.some(c => resolved.toLowerCase().startsWith(c.toLowerCase()))) {
            return res.status(403).json({ error: 'Cannot wipe critical system directories' });
        }
        console.log(`[WIPEX] Custom path wipe: ${resolved} (${standard || 'DOD_5220_22_M'}, ${passes || 3} passes)`);
        const result = await wipeDirectory(resolved, passes || 3, standard || 'DOD_5220_22_M');
        insertEvent.run('SCRIBE', 'WIPEX_CUSTOM_PATH', 'critical',
            `Custom path wiped: ${resolved} — ${result.filesWiped} files destroyed`,
            JSON.stringify({ path: resolved, filesWiped: result.filesWiped }));
        res.json(result);
    } catch (err) {
        console.error('[WIPEX] Custom path wipe error:', err.message);
        res.status(500).json({ error: err.message });
    }
});

app.post('/api/wipex', async (req, res) => {
    try {
        console.log('[WIPEX] Executing full data destruction...');
        const options = req.body || {};
        const wipeSummary = await executeFullWipe(options);
        const certResult = await generateWipeXCertificate(wipeSummary);

        insertEvent.run('SCRIBE', 'WIPEX_EXECUTED', 'critical',
            `WipeX destruction complete: ${wipeSummary.requestId}`,
            JSON.stringify(wipeSummary));

        agentBus.emit('WIPEX_COMPLETE', { wipeSummary, certificate: certResult });
        broadcast({ type: 'wipex_complete', data: { wipeSummary, certificate: certResult } });

        res.json({ wipeSummary, certificate: certResult });
    } catch (err) {
        console.error('[WIPEX] Error:', err.message);
        res.status(500).json({ error: err.message });
    }
});

app.post('/api/vulnerability-scan', async (req, res) => {
    try {
        console.log('[VULANNER] Starting vulnerability analysis...');
        const threatData = latestScanData;
        const vulnerabilities = await analyzeVulnerabilities(threatData);

        insertEvent.run('VULANNER', 'VULNERABILITY_SCAN', 'info',
            `Vulnerability analysis complete: ${vulnerabilities.length} findings`,
            JSON.stringify(vulnerabilities.slice(0, 5)));

        agentBus.emit('VULNERABILITY_SCAN_COMPLETE', { vulnerabilities });
        broadcast({ type: 'vulnerability_scan', data: vulnerabilities });

        res.json({ vulnerabilities, timestamp: new Date().toISOString() });
    } catch (err) {
        console.error('[VULANNER] Error:', err.message);
        res.status(500).json({ error: err.message });
    }
});

app.get('/api/vulnerability-report', (req, res) => {
    try {
        const report = getVulnerabilityReport();
        res.json(report);
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.post('/api/compliance-audit', async (req, res) => {
    try {
        const { frameworks = ['PCI-DSS', 'HIPAA', 'SOC2', 'ISO27001'] } = req.body;
        console.log('[COMPLIANT] Running compliance audit for:', frameworks);

        const auditResults = await runComplianceAudit(frameworks);

        insertEvent.run('COMPLIANT', 'COMPLIANCE_AUDIT', 'info',
            `Compliance audit complete: ${frameworks.length} frameworks`,
            JSON.stringify(auditResults.slice(0, 3)));

        agentBus.emit('COMPLIANCE_AUDIT_COMPLETE', { auditResults });
        broadcast({ type: 'compliance_audit', data: auditResults });

        res.json({ auditResults, timestamp: new Date().toISOString() });
    } catch (err) {
        console.error('[COMPLIANT] Error:', err.message);
        res.status(500).json({ error: err.message });
    }
});

app.post('/api/security-scan', async (req, res) => {
    try {
        const { workflow, targets } = req.body;
        if (!workflow) {
            return res.status(400).json({ error: 'workflow parameter required' });
        }

        console.log('[TOOLMASTER] Executing workflow:', workflow);
        const results = await executeToolWorkflow(workflow, targets || []);

        insertEvent.run('TOOLMASTER', 'TOOL_WORKFLOW_EXECUTED', 'info',
            `Tool workflow ${workflow} complete`,
            JSON.stringify(results.slice(0, 3)));

        agentBus.emit('TOOL_WORKFLOW_COMPLETE', { workflow, results });
        broadcast({ type: 'tool_workflow', data: { workflow, results } });

        res.json({ workflow, results, timestamp: new Date().toISOString() });
    } catch (err) {
        console.error('[TOOLMASTER] Error:', err.message);
        res.status(500).json({ error: err.message });
    }
});

app.get('/api/tools', (req, res) => {
    try {
        const tools = getToolStatus();
        res.json(tools);
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.get('/api/workflows', (req, res) => {
    try {
        const workflows = listWorkflows();
        res.json(workflows);
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.get('/api/scan', (req, res) => {
    res.json(latestScanData);
});

// ── Start Server ───────────────────────────────────────
server.listen(PORT, () => {
    console.log(`
╔═══════════════════════════════════════════════════════════╗
║                                                           ║
║   █████  ██      ██ ███████ ███████   TERMINAL            ║
║  ██   ██ ██      ██ ██      ██        v2.0.0              ║
║  ███████ ██      ██ ███████ ███████   AEGIS-X ENABLED     ║
║  ██   ██ ██      ██      ██      ██   PORT: ${PORT}           ║
║  ██   ██ ███████ ██ ███████ ███████   STATUS: ONLINE      ║
║                                                           ║
║  Agents: HAWK ● IRIS ● AEGIS ● SCRIBE ● AEGIS-X          ║
║  Scanner: Every 5s | Metrics: Every 2s                    ║
║  AI: Ollama (aliss-core) + RAG Knowledge Base             ║
║                                                           ║
╚═══════════════════════════════════════════════════════════╝
  `);
});
