/**
 * ALISS RAG (Retrieval-Augmented Generation) Knowledge Base
 * 
 * Provides contextual cybersecurity knowledge to the AI model by:
 * 1. Maintaining a local knowledge base of MITRE ATT&CK, CVEs, security best practices
 * 2. Indexing and retrieving relevant knowledge based on query context
 * 3. Appending retrieved knowledge to AI prompts for more accurate responses
 */

// ═══════════════════════════════════════════════════════════
const fs = require('fs');
const path = require('path');

// ═══════════════════════════════════════════════════════════
// KNOWLEDGE BASE LOAD
// ═══════════════════════════════════════════════════════════

let MITRE_ATTACK = {};
let CVE_DATABASE = [];
let SECURITY_PRACTICES = {};
let APT_PROFILES = {};

try {
    console.log('[RAG] Loading massive intelligence database...');
    const dataPath = path.join(__dirname, 'rag-data.json');
    const rawData = fs.readFileSync(dataPath, 'utf8');
    const db = JSON.parse(rawData);

    MITRE_ATTACK = db.MITRE_ATTACK || {};
    CVE_DATABASE = db.CVE_DATABASE || [];
    APT_PROFILES = db.APT_PROFILES || {};
    SECURITY_PRACTICES = db.SECURITY_PRACTICES || {};

    console.log(`[RAG] Loaded ${Object.keys(MITRE_ATTACK).length} MITRE techniques, ${CVE_DATABASE.length} CVEs, ${Object.keys(APT_PROFILES).length} APTs.`);
} catch (e) {
    console.error('[RAG] Failed to load rag-data.json. Run node build-rag.js first.', e.message);
}

// ═══════════════════════════════════════════════════════════
// RAG RETRIEVAL ENGINE
// ═══════════════════════════════════════════════════════════

/**
 * Retrieve relevant knowledge based on query context
 * Uses keyword matching and context analysis to find relevant KB entries
 */
function retrieveKnowledge(query, systemData = {}) {
    const results = [];
    const q = (query || '').toLowerCase();
    const dataStr = JSON.stringify(systemData).toLowerCase();
    const combined = q + ' ' + dataStr;

    // Match MITRE ATT&CK techniques
    const matchedTechniques = [];
    for (const [id, technique] of Object.entries(MITRE_ATTACK)) {
        const nameMatch = combined.includes(technique.name.toLowerCase());
        const tacticMatch = combined.includes(technique.tactic.toLowerCase());
        const indicatorMatch = technique.indicators?.some(i => combined.includes(i.toLowerCase()));

        if (nameMatch || indicatorMatch) {
            matchedTechniques.push({ id, ...technique, relevance: 'HIGH' });
        } else if (tacticMatch) {
            matchedTechniques.push({ id, ...technique, relevance: 'MEDIUM' });
        }
    }
    if (matchedTechniques.length > 0) {
        results.push({
            type: 'MITRE_ATTACK',
            data: matchedTechniques.slice(0, 8)
        });
    }

    // Match CVEs
    const matchedCVEs = CVE_DATABASE.filter(cve =>
        combined.includes(cve.id.toLowerCase()) ||
        combined.includes(cve.product.toLowerCase()) ||
        (cve.exploited && combined.includes('exploit'))
    );
    if (matchedCVEs.length > 0) {
        results.push({ type: 'CVE', data: matchedCVEs });
    }

    // Match APT profiles
    const matchedAPTs = Object.entries(APT_PROFILES).filter(([name, apt]) =>
        combined.includes(name.toLowerCase()) ||
        apt.aliases.some(a => combined.includes(a.toLowerCase())) ||
        apt.tools.some(t => combined.includes(t.toLowerCase()))
    );
    if (matchedAPTs.length > 0) {
        results.push({ type: 'APT', data: matchedAPTs.map(([name, data]) => ({ name, ...data })) });
    }

    // Context-based security practices
    if (combined.match(/harden|secure|protect|mitigat|remediat|fix|patch/)) {
        results.push({ type: 'PRACTICES', data: SECURITY_PRACTICES });
    }

    // Port-specific knowledge
    const portMatches = combined.match(/port\s*(\d+)/g);
    if (portMatches) {
        const portKnowledge = {
            '22': 'SSH — Check for brute force (Event ID 4625), key-based auth preferred',
            '80': 'HTTP — Unencrypted web traffic, potential data exposure',
            '443': 'HTTPS — Check certificate validity, potential C2 over HTTPS',
            '445': 'SMB — High-risk, used for lateral movement (PsExec, WMI), should be blocked at perimeter',
            '3389': 'RDP — Remote Desktop, common target for brute force and BlueKeep (CVE-2019-0708)',
            '4444': 'Metasploit default Meterpreter port — CRITICAL if outbound',
            '5985': 'WinRM HTTP — PowerShell Remoting, lateral movement vector',
            '5986': 'WinRM HTTPS — Encrypted PowerShell Remoting',
            '8080': 'HTTP Alternate — Common for web proxies and dev servers',
            '1433': 'MSSQL — Database access, SQL injection target',
            '3306': 'MySQL — Database access',
            '11434': 'Ollama API — Local LLM service',
            '31337': 'Common backdoor port — CRITICAL',
            '1234': 'Common reverse shell port — CRITICAL',
            '6379': 'Redis — Often exposed without authentication',
        };
        results.push({ type: 'PORT_INTEL', data: portKnowledge });
    }

    // Process-specific knowledge
    const suspiciousProcesses = {
        'powershell': { risk: 'HIGH', mitre: 'T1059.001', note: 'Check for encoded commands, download cradles, and unusual parent processes' },
        'cmd': { risk: 'MEDIUM', mitre: 'T1059.003', note: 'Check parent process — suspicious if spawned by Office, browser, or service' },
        'svchost': { risk: 'MEDIUM', mitre: 'T1036', note: 'Must run from C:\\Windows\\System32. Any other path = MASQUERADING' },
        'mimikatz': { risk: 'CRITICAL', mitre: 'T1003', note: 'Credential dumping tool. Immediate incident response required.' },
        'nc': { risk: 'HIGH', mitre: 'T1059', note: 'NetCat — common for reverse shells and data exfiltration' },
        'psexec': { risk: 'HIGH', mitre: 'T1021.002', note: 'SysInternals tool commonly abused for lateral movement' },
        'wmic': { risk: 'MEDIUM', mitre: 'T1047', note: 'WMI command-line tool. Check for remote execution queries.' },
    };

    const procMatches = Object.entries(suspiciousProcesses).filter(([name]) => combined.includes(name));
    if (procMatches.length > 0) {
        results.push({ type: 'PROCESS_INTEL', data: Object.fromEntries(procMatches) });
    }

    return results;
}

/**
 * Format retrieved knowledge into a prompt-friendly string
 */
function formatRAGContext(knowledge) {
    if (!knowledge || knowledge.length === 0) return '';

    let context = '\n\n═══ RAG KNOWLEDGE BASE CONTEXT ═══\n';

    for (const entry of knowledge) {
        switch (entry.type) {
            case 'MITRE_ATTACK':
                context += '\n📋 MITRE ATT&CK MATCHES:\n';
                for (const t of entry.data) {
                    context += `  ${t.id} ${t.name} [${t.tactic}] — ${t.description}\n`;
                    context += `    Indicators: ${t.indicators?.join(', ')}\n`;
                    context += `    Mitigations: ${t.mitigations?.join(', ')}\n`;
                }
                break;
            case 'CVE':
                context += '\n🔒 RELEVANT CVEs:\n';
                for (const c of entry.data) {
                    context += `  ${c.id} (${c.product}) — CVSS ${c.cvss} [${c.severity}] ${c.exploited ? '⚠ ACTIVELY EXPLOITED' : ''}\n`;
                    context += `    ${c.description}\n`;
                }
                break;
            case 'APT':
                context += '\n🎯 APT GROUP MATCHES:\n';
                for (const a of entry.data) {
                    context += `  ${a.name} (${a.aliases.join(', ')}) — ${a.nation}\n`;
                    context += `    Targets: ${a.targets}\n    Tools: ${a.tools.join(', ')}\n`;
                }
                break;
            case 'PORT_INTEL':
                context += '\n🔌 PORT INTELLIGENCE:\n';
                for (const [port, info] of Object.entries(entry.data)) {
                    context += `  Port ${port}: ${info}\n`;
                }
                break;
            case 'PROCESS_INTEL':
                context += '\n⚙️ PROCESS INTELLIGENCE:\n';
                for (const [name, info] of Object.entries(entry.data)) {
                    context += `  ${name}: [${info.risk}] MITRE:${info.mitre} — ${info.note}\n`;
                }
                break;
            case 'PRACTICES':
                context += '\n🛡️ SECURITY BEST PRACTICES (contextual):\n';
                const practices = entry.data;
                if (practices.windows_hardening) {
                    context += '  Windows Hardening:\n';
                    practices.windows_hardening.slice(0, 5).forEach(p => context += `    • ${p}\n`);
                }
                break;
        }
    }

    context += '═══ END RAG CONTEXT ═══\n';
    return context;
}

/**
 * Augment a prompt with RAG context
 */
function augmentPrompt(systemPrompt, userMessage, systemData = {}) {
    const knowledge = retrieveKnowledge(userMessage, systemData);
    const ragContext = formatRAGContext(knowledge);
    return systemPrompt + ragContext;
}

module.exports = {
    MITRE_ATTACK, CVE_DATABASE, SECURITY_PRACTICES, APT_PROFILES,
    retrieveKnowledge, formatRAGContext, augmentPrompt
};
