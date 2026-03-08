const { insertEvent, updateAgentStatus } = require('../db');
const { exec } = require('child_process');

// VULANNER: Real Vulnerability Analysis & Remediation Agent
// Performs actual system checks: open ports, weak configs, missing patches, exposed services

let eventEmitter = null;
let vulnerabilityLog = [];

function execCheck(cmd, opts = {}) {
    return new Promise((resolve) => {
        exec(cmd, { encoding: 'utf8', windowsHide: true, maxBuffer: 5 * 1024 * 1024, timeout: 15000, ...opts }, (err, stdout) => {
            resolve(err ? '' : (stdout || ''));
        });
    });
}

const SEVERITY_LEVELS = {
    CRITICAL: 9,
    HIGH: 7,
    MEDIUM: 5,
    LOW: 3,
    INFO: 1
};

function initVulanner(emitter) {
    eventEmitter = emitter;
    updateAgentStatus.run('VULANNER', 'READY', 'Real vulnerability analysis engine initialized');
    console.log('[VULANNER] 🔍 Agent online — Real system vulnerability assessment');

    emitter.on('THREAT_DETECTED', (data) => {
        if (data.risk_score > 7) {
            analyzeVulnerabilities(data);
        }
    });
}

async function analyzeVulnerabilities(threatData) {
    updateAgentStatus.run('VULANNER', 'ANALYZING', 'Performing real system vulnerability assessment...');

    const vulnerabilities = [];

    // Run all checks in parallel
    const [netstat, hotfixes, firewallProfile, passwordPolicy, services, shares, auditPolicy, users] = await Promise.all([
        execCheck('netstat -ano'),
        execCheck('powershell -NoProfile -Command "Get-HotFix | Select-Object -First 20 | Format-Table -AutoSize | Out-String"'),
        execCheck('netsh advfirewall show allprofiles state'),
        execCheck('net accounts'),
        execCheck('powershell -NoProfile -Command "Get-Service | Where-Object {$_.Status -eq \'Running\'} | Select-Object Name,DisplayName,StartType | Format-Table -AutoSize | Out-String"'),
        execCheck('net share'),
        execCheck('auditpol /get /category:*'),
        execCheck('net user')
    ]);

    // 1. Check for high-risk listening ports
    const listeningLines = netstat.split('\n').filter(l => l.includes('LISTENING'));
    const riskyPorts = { 21: 'FTP', 23: 'Telnet', 25: 'SMTP', 445: 'SMB', 3389: 'RDP', 1433: 'MSSQL', 3306: 'MySQL', 5432: 'PostgreSQL', 1521: 'Oracle', 27017: 'MongoDB', 6379: 'Redis', 9200: 'Elasticsearch', 11211: 'Memcached', 5900: 'VNC' };
    for (const line of listeningLines) {
        const portMatch = line.match(/:(\d+)\s/);
        if (portMatch) {
            const port = parseInt(portMatch[1]);
            if (riskyPorts[port]) {
                const bindMatch = line.match(/\s+([\d.:\[\]]+):(\d+)\s/);
                const bindAddr = bindMatch ? bindMatch[1] : 'unknown';
                const isExposed = bindAddr === '0.0.0.0' || bindAddr === '[::]';
                vulnerabilities.push({
                    id: `EXPOSED_${riskyPorts[port].toUpperCase()}`,
                    name: `${riskyPorts[port]} Service Exposed (Port ${port})`,
                    severity: isExposed ? 'HIGH' : 'MEDIUM',
                    cvss: isExposed ? 8.1 : 5.5,
                    description: `${riskyPorts[port]} is listening on ${bindAddr}:${port}${isExposed ? ' — bound to ALL interfaces (externally accessible)' : ''}`,
                    discoveryMethod: 'Live netstat port scan',
                    proofOfConcept: true,
                    remediationSteps: [
                        `Restrict ${riskyPorts[port]} to localhost or trusted subnets`,
                        `Add firewall rule: netsh advfirewall firewall add rule name="Block ${riskyPorts[port]}" dir=in action=block localport=${port} protocol=tcp`,
                        `Disable service if not needed`
                    ],
                    timeToFix: '1-2 hours'
                });
            }
        }
    }

    // 2. Check firewall status
    const firewallOff = firewallProfile.toLowerCase().includes('off');
    if (firewallOff) {
        vulnerabilities.push({
            id: 'FIREWALL_DISABLED',
            name: 'Windows Firewall Disabled',
            severity: 'CRITICAL',
            cvss: 9.5,
            description: 'One or more Windows Firewall profiles are disabled — system is exposed to network attacks',
            discoveryMethod: 'netsh advfirewall status check',
            proofOfConcept: true,
            remediationSteps: [
                'Enable all firewall profiles: netsh advfirewall set allprofiles state on',
                'Review and configure inbound/outbound rules',
                'Enable firewall logging'
            ],
            timeToFix: '30 minutes'
        });
    }

    // 3. Password policy weakness
    const minPwdMatch = passwordPolicy.match(/Minimum password length\s+(\d+)/i);
    const maxAgeMatch = passwordPolicy.match(/Maximum password age[^\d]*(\d+)/i);
    const minLen = minPwdMatch ? parseInt(minPwdMatch[1]) : 0;
    const maxAge = maxAgeMatch ? parseInt(maxAgeMatch[1]) : 999;

    if (minLen < 8) {
        vulnerabilities.push({
            id: 'WEAK_PASSWORD_POLICY',
            name: `Weak Password Policy (min length: ${minLen})`,
            severity: minLen === 0 ? 'CRITICAL' : 'HIGH',
            cvss: minLen === 0 ? 9.0 : 7.5,
            description: `Minimum password length is ${minLen} characters — should be 12+ for security`,
            discoveryMethod: 'net accounts policy check',
            proofOfConcept: true,
            remediationSteps: [
                'Set minimum password length to 12+: net accounts /minpwlen:12',
                'Enable password complexity requirements',
                'Set maximum password age to 90 days: net accounts /maxpwage:90'
            ],
            timeToFix: '30 minutes'
        });
    }

    if (maxAge > 180 || maxAge === 0) {
        vulnerabilities.push({
            id: 'NO_PASSWORD_EXPIRY',
            name: 'Passwords Never Expire or Expire Too Late',
            severity: 'MEDIUM',
            cvss: 5.5,
            description: `Password maximum age set to ${maxAge === 0 ? 'unlimited' : maxAge + ' days'} — should be 90 days`,
            discoveryMethod: 'net accounts policy check',
            proofOfConcept: true,
            remediationSteps: ['Set max password age: net accounts /maxpwage:90'],
            timeToFix: '15 minutes'
        });
    }

    // 4. Check for missing patches (hotfix gap)
    const hotfixLines = hotfixes.split('\n').filter(l => l.trim() && l.includes('KB'));
    const recentHotfixDates = hotfixLines.map(l => {
        const dateMatch = l.match(/(\d{1,2}\/\d{1,2}\/\d{4})/);
        return dateMatch ? new Date(dateMatch[1]) : null;
    }).filter(d => d);
    const latestPatch = recentHotfixDates.length > 0 ? Math.max(...recentHotfixDates.map(d => d.getTime())) : 0;
    const daysSinceUpdate = latestPatch ? Math.floor((Date.now() - latestPatch) / (1000 * 60 * 60 * 24)) : 999;

    if (daysSinceUpdate > 30) {
        vulnerabilities.push({
            id: 'MISSING_PATCHES',
            name: `System Not Patched (${daysSinceUpdate} days since last update)`,
            severity: daysSinceUpdate > 90 ? 'CRITICAL' : 'HIGH',
            cvss: daysSinceUpdate > 90 ? 9.0 : 7.5,
            description: `Last Windows Update was ${daysSinceUpdate} days ago (${hotfixLines.length} hotfixes installed). Unpatched systems are vulnerable to known CVEs.`,
            discoveryMethod: 'Get-HotFix date analysis',
            proofOfConcept: true,
            remediationSteps: [
                'Run Windows Update immediately',
                'Enable automatic updates',
                'Review critical patches from Microsoft Security Response Center'
            ],
            timeToFix: '2-4 hours'
        });
    }

    // 5. Network shares exposed
    const shareLines = shares.split('\n').filter(l => l.trim() && !l.includes('---') && !l.includes('Share name'));
    const exposedShares = shareLines.filter(l => !l.includes('$') || l.includes('C$') || l.includes('ADMIN$'));
    if (exposedShares.length > 2) {
        vulnerabilities.push({
            id: 'EXPOSED_SHARES',
            name: `${exposedShares.length} Network Shares Accessible`,
            severity: 'MEDIUM',
            cvss: 6.0,
            description: `Found ${exposedShares.length} active network shares. Admin/default shares could allow lateral movement.`,
            discoveryMethod: 'net share enumeration',
            proofOfConcept: true,
            remediationSteps: [
                'Remove unnecessary shares: net share sharename /delete',
                'Restrict admin shares via registry or GPO',
                'Audit share permissions'
            ],
            timeToFix: '1 hour'
        });
    }

    // 6. Audit policy gaps
    if (auditPolicy && (auditPolicy.includes('No Auditing') || auditPolicy.includes('Not configured'))) {
        const noAudit = (auditPolicy.match(/No Auditing/gi) || []).length;
        if (noAudit > 3) {
            vulnerabilities.push({
                id: 'WEAK_AUDIT_POLICY',
                name: `Insufficient Audit Logging (${noAudit} categories unaudited)`,
                severity: 'HIGH',
                cvss: 7.0,
                description: `${noAudit} audit policy categories have "No Auditing" — attackers can operate without detection`,
                discoveryMethod: 'auditpol /get enumeration',
                proofOfConcept: true,
                remediationSteps: [
                    'Enable audit policies: auditpol /set /category:"Logon/Logoff" /success:enable /failure:enable',
                    'Enable object access, privilege use, and account management auditing',
                    'Configure SIEM log forwarding'
                ],
                timeToFix: '1-2 hours'
            });
        }
    }

    // 7. Check for outbound connections to unusual ports (C2 indicator)
    const establishedLines = netstat.split('\n').filter(l => l.includes('ESTABLISHED'));
    const c2Ports = [4444, 5555, 1337, 31337, 6667, 9999, 1234, 8888, 12345];
    for (const line of establishedLines) {
        const foreignMatch = line.match(/\s+[\d.:\[\]]+:\d+\s+([\d.]+):(\d+)\s/);
        if (foreignMatch) {
            const port = parseInt(foreignMatch[2]);
            if (c2Ports.includes(port)) {
                vulnerabilities.push({
                    id: `C2_CHANNEL_${port}`,
                    name: `Potential C2 Connection on Port ${port}`,
                    severity: 'CRITICAL',
                    cvss: 9.5,
                    description: `ESTABLISHED connection to ${foreignMatch[1]}:${port} — known C2/backdoor port`,
                    discoveryMethod: 'Live netstat C2 port scan',
                    proofOfConcept: true,
                    remediationSteps: [
                        `Block outbound traffic to port ${port}`,
                        `Investigate process: netstat -anb | findstr :${port}`,
                        `Kill the connecting process and scan for malware`
                    ],
                    timeToFix: '1 hour'
                });
            }
        }
    }

    vulnerabilityLog.push({
        timestamp: new Date().toISOString(),
        vulnerabilities,
        analysisScore: calculateAnalysisScore(vulnerabilities)
    });

    if (eventEmitter) {
        eventEmitter.emit('VULNERABILITIES_ANALYZED', {
            agent: 'VULANNER',
            vulnerabilities,
            criticalCount: vulnerabilities.filter(v => v.severity === 'CRITICAL').length,
            totalRiskScore: vulnerabilities.reduce((sum, v) => sum + v.cvss, 0),
            timestamp: new Date().toISOString()
        });
    }

    insertEvent.run('VULANNER', 'VULNERABILITY_ANALYSIS', 
        vulnerabilities.some(v => v.severity === 'CRITICAL') ? 'critical' : 'warning',
        `[VULANNER] Real scan: ${vulnerabilities.length} vulnerabilities found (${vulnerabilities.filter(v => v.severity === 'CRITICAL').length} critical)`,
        JSON.stringify({ count: vulnerabilities.length, top: vulnerabilities.slice(0, 5) })
    );

    updateAgentStatus.run('VULANNER', 'READY', `Found ${vulnerabilities.length} real vulnerabilities (${vulnerabilities.filter(v => v.severity === 'CRITICAL').length} critical)`);

    return vulnerabilities;
}

function calculateRemediationPlan(vulnerabilities) {
    const plan = {
        immediate: [],      // CRITICAL & HIGH
        shortTerm: [],       // MEDIUM within 7 days
        longTerm: [],        // LOW & INFO within 30 days
        estimatedCost: 0,
        estimatedDays: 0
    };

    vulnerabilities.forEach(vuln => {
        const item = {
            vulnerability: vuln.id,
            description: vuln.name,
            severity: vuln.severity,
            steps: vuln.remediationSteps,
            timeEstimate: vuln.timeToFix
        };

        if (vuln.severity === 'CRITICAL' || vuln.severity === 'HIGH') {
            plan.immediate.push(item);
        } else if (vuln.severity === 'MEDIUM') {
            plan.shortTerm.push(item);
        } else {
            plan.longTerm.push(item);
        }
    });

    plan.estimatedDays = plan.immediate.length * 4 + plan.shortTerm.length * 2;
    plan.estimatedCost = (plan.immediate.length * 8000) + (plan.shortTerm.length * 2000) + (plan.longTerm.length * 500);

    return plan;
}

function calculateAnalysisScore(vulnerabilities) {
    const criticalCount = vulnerabilities.filter(v => v.severity === 'CRITICAL').length;
    const highCount = vulnerabilities.filter(v => v.severity === 'HIGH').length;
    return (criticalCount * 5) + (highCount * 2);
}

function getVulnerabilityReport() {
    return {
        totalAnalyzed: vulnerabilityLog.length,
        vulnerabilities: vulnerabilityLog.slice(-20),
        recommendations: 'Focus on CRITICAL vulnerabilities first — patch within 4 hours'
    };
}

module.exports = { 
    initVulanner, 
    analyzeVulnerabilities, 
    calculateRemediationPlan, 
    getVulnerabilityReport 
};
