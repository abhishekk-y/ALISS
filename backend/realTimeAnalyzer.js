const { exec } = require('child_process');
const os = require('os');

function execAsync(cmd, opts = {}) {
    return new Promise((resolve) => {
        exec(cmd, { encoding: 'utf8', windowsHide: true, maxBuffer: 10 * 1024 * 1024, ...opts }, (err, stdout) => {
            if (err) resolve('');
            else resolve(stdout || '');
        });
    });
}

// ── RESULT CACHE — expensive PowerShell vectors cached for 30s ──
const _cache = {};
function cachedAnalysis(name, fn, ttlMs = 30000) {
    return async () => {
        const now = Date.now();
        if (_cache[name] && (now - _cache[name].ts) < ttlMs) return _cache[name].result;
        try {
            const result = await fn();
            _cache[name] = { result, ts: now };
            return result;
        } catch (e) {
            return _cache[name]?.result || [];
        }
    };
}

// ═══════════════════════════════════════════════════════════
// INTENSIVE REAL-TIME THREAT DETECTION ENGINE
// 40+ signatures, 8 analysis vectors, baseline learning
// ═══════════════════════════════════════════════════════════

// Adaptive baseline — learns from first 5 scans
let baselineState = {
    connectionCount: [],
    processCount: [],
    listeningPorts: new Set(),
    knownProcesses: new Set(),
    scansSinceStart: 0,
    baselineLocked: false
};

// ── THREAT SIGNATURES (40+) ──
const THREAT_SIGNATURES = {
    // Credential theft
    'mimikatz': { severity: 'CRITICAL', category: 'credential_theft', description: 'Mimikatz credential harvesting tool', mitre: 'T1003' },
    'lsass': { severity: 'HIGH', category: 'credential_theft', description: 'LSASS memory access (credential dump)', mitre: 'T1003.001' },
    'procdump': { severity: 'HIGH', category: 'credential_theft', description: 'Process memory dumper targeting LSASS', mitre: 'T1003.001' },
    'lazagne': { severity: 'CRITICAL', category: 'credential_theft', description: 'LaZagne password recovery tool', mitre: 'T1555' },
    'rubeus': { severity: 'CRITICAL', category: 'credential_theft', description: 'Kerberos attack toolkit (Rubeus)', mitre: 'T1558' },
    'secretsdump': { severity: 'CRITICAL', category: 'credential_theft', description: 'Impacket secrets dump', mitre: 'T1003.002' },
    'pypykatz': { severity: 'CRITICAL', category: 'credential_theft', description: 'Python Mimikatz variant', mitre: 'T1003' },

    // Lateral movement
    'psexec': { severity: 'HIGH', category: 'lateral_movement', description: 'PsExec remote execution', mitre: 'T1569.002' },
    'wmiexec': { severity: 'HIGH', category: 'lateral_movement', description: 'WMI remote execution', mitre: 'T1047' },
    'smbexec': { severity: 'HIGH', category: 'lateral_movement', description: 'SMB remote execution', mitre: 'T1021.002' },
    'crackmapexec': { severity: 'CRITICAL', category: 'lateral_movement', description: 'CrackMapExec network pentesting', mitre: 'T1021' },
    'evil-winrm': { severity: 'CRITICAL', category: 'lateral_movement', description: 'Evil-WinRM PowerShell remoting', mitre: 'T1021.006' },

    // Reverse shells / C2
    'ncat': { severity: 'HIGH', category: 'reverse_shell', description: 'Ncat reverse shell listener', mitre: 'T1059' },
    'nc.exe': { severity: 'HIGH', category: 'reverse_shell', description: 'Netcat reverse shell', mitre: 'T1059' },
    'socat': { severity: 'HIGH', category: 'reverse_shell', description: 'Socket relay (reverse shell)', mitre: 'T1059' },
    'chisel': { severity: 'HIGH', category: 'tunneling', description: 'Chisel TCP tunnel proxy', mitre: 'T1572' },
    'ligolo': { severity: 'HIGH', category: 'tunneling', description: 'Ligolo reverse tunnel', mitre: 'T1090' },
    'ngrok': { severity: 'MEDIUM', category: 'tunneling', description: 'Ngrok tunnel (data exfil risk)', mitre: 'T1572' },
    'plink': { severity: 'HIGH', category: 'tunneling', description: 'PuTTY Link SSH tunnel', mitre: 'T1572' },

    // Reconnaissance
    'sharphound': { severity: 'HIGH', category: 'recon', description: 'BloodHound AD recon collector', mitre: 'T1087' },
    'bloodhound': { severity: 'HIGH', category: 'recon', description: 'BloodHound AD attack path mapper', mitre: 'T1087' },
    'seatbelt': { severity: 'HIGH', category: 'recon', description: 'Seatbelt host survey tool', mitre: 'T1082' },
    'sharpup': { severity: 'HIGH', category: 'recon', description: 'SharpUp privilege escalation check', mitre: 'T1068' },
    'winpeas': { severity: 'HIGH', category: 'privesc', description: 'WinPEAS privilege escalation scanner', mitre: 'T1068' },
    'linpeas': { severity: 'HIGH', category: 'privesc', description: 'LinPEAS privilege escalation scanner', mitre: 'T1068' },

    // Exploitation frameworks
    'meterpreter': { severity: 'CRITICAL', category: 'exploitation', description: 'Metasploit Meterpreter payload', mitre: 'T1059' },
    'cobaltstrike': { severity: 'CRITICAL', category: 'exploitation', description: 'Cobalt Strike beacon', mitre: 'T1071.001' },
    'beacon': { severity: 'CRITICAL', category: 'exploitation', description: 'C2 beacon payload', mitre: 'T1071.001' },
    'powersploit': { severity: 'CRITICAL', category: 'exploitation', description: 'PowerSploit offensive framework', mitre: 'T1059.001' },
    'empire': { severity: 'CRITICAL', category: 'exploitation', description: 'PowerShell Empire framework', mitre: 'T1059.001' },
    'sliver': { severity: 'CRITICAL', category: 'exploitation', description: 'Sliver C2 implant', mitre: 'T1071' },

    // LOLBins abuse
    'certutil': { severity: 'HIGH', category: 'lolbin', description: 'CertUtil download cradle / encoding', mitre: 'T1105' },
    'bitsadmin': { severity: 'HIGH', category: 'lolbin', description: 'BitsAdmin download abuse', mitre: 'T1197' },
    'mshta': { severity: 'HIGH', category: 'lolbin', description: 'MSHTA script execution', mitre: 'T1218.005' },
    'regsvr32': { severity: 'HIGH', category: 'lolbin', description: 'Regsvr32 proxy execution', mitre: 'T1218.010' },
    'msbuild': { severity: 'HIGH', category: 'lolbin', description: 'MSBuild inline task execution', mitre: 'T1127.001' },
    'installutil': { severity: 'HIGH', category: 'lolbin', description: 'InstallUtil bypass execution', mitre: 'T1218.004' },

    // Ransomware / destruction
    'cryptominer': { severity: 'CRITICAL', category: 'resource_theft', description: 'Cryptocurrency miner', mitre: 'T1496' },
    'ransomware': { severity: 'CRITICAL', category: 'encryption', description: 'Ransomware indicator', mitre: 'T1486' },
    'vssadmin': { severity: 'HIGH', category: 'defense_evasion', description: 'Volume shadow copy manipulation', mitre: 'T1490' },
    'bcdedit': { severity: 'HIGH', category: 'defense_evasion', description: 'Boot config tampering', mitre: 'T1490' },
    'wbadmin': { severity: 'HIGH', category: 'defense_evasion', description: 'Backup deletion tool', mitre: 'T1490' },

    // PowerShell abuse
    'powershell -enc': { severity: 'HIGH', category: 'obfuscation', description: 'Encoded PowerShell command', mitre: 'T1027' },
    'powershell -nop': { severity: 'HIGH', category: 'evasion', description: 'No-profile PowerShell execution', mitre: 'T1059.001' },
    'invoke-webrequest': { severity: 'HIGH', category: 'download', description: 'PowerShell web download', mitre: 'T1105' },
    'invoke-expression': { severity: 'HIGH', category: 'injection', description: 'PowerShell expression injection', mitre: 'T1059.001' },
    'iex (': { severity: 'HIGH', category: 'injection', description: 'IEX injection shorthand', mitre: 'T1059.001' },
    'downloadstring': { severity: 'HIGH', category: 'download', description: 'In-memory download cradle', mitre: 'T1059.001' },
    'invoke-mimikatz': { severity: 'CRITICAL', category: 'credential_theft', description: 'PowerShell Mimikatz', mitre: 'T1003' },

    // Persistence
    'backdoor': { severity: 'CRITICAL', category: 'persistence', description: 'Backdoor implant', mitre: 'T1547' },
};

// C2 known ports — broader list
const C2_PORTS = new Set([4444, 4445, 4443, 5555, 1337, 31337, 6667, 6668, 6669, 9999, 1234, 8888, 12345, 
    2222, 3333, 7777, 13337, 8443, 1080, 9090, 5353, 6666, 53, 443, 80]);
// Legitimate high-traffic ports to exclude from flagging
const SAFE_PORTS = new Set([80, 443, 3001, 5173, 11434, 8080, 3000, 5000]);

// ── NETWORK ANALYSIS (deep) ──
async function analyzeNetworkConnections() {
    try {
        const anomalies = [];
        const raw = await execAsync('netstat -ano', { timeout: 5000 });
        const lines = raw.split('\n').filter(l => l.trim());
        
        const established = [];
        const listening = [];
        const externalIPs = new Map(); // IP → count (for C2 beacon detection)

        for (const line of lines) {
            const parts = line.trim().split(/\s+/);
            if (parts.length < 5) continue;
            const proto = parts[0];
            const localAddr = parts[1];
            const remoteAddr = parts[2];
            const state = parts[3];
            const pid = parts[4];
            if (!['TCP', 'UDP'].includes(proto)) continue;

            const remoteIP = remoteAddr.split(':')[0];
            const remotePort = parseInt(remoteAddr.split(':')[1] || '0');
            const localPort = parseInt(localAddr.split(':').pop() || '0');

            if (state === 'ESTABLISHED') {
                established.push({ remoteIP, remotePort, localPort, pid });

                // Track external IPs for C2 beacon detection
                if (remoteIP && remoteIP !== '127.0.0.1' && remoteIP !== '0.0.0.0' &&
                    !remoteIP.startsWith('192.168.') && !remoteIP.startsWith('10.') && !remoteIP.startsWith('172.')) {
                    externalIPs.set(remoteIP, (externalIPs.get(remoteIP) || 0) + 1);
                }

                // C2 port detection
                if (C2_PORTS.has(remotePort) && !SAFE_PORTS.has(remotePort)) {
                    anomalies.push({
                        type: 'C2_PORT_CONNECTION',
                        severity: remotePort === 4444 || remotePort === 31337 ? 'CRITICAL' : 'HIGH',
                        description: `Outbound connection to C2-associated port ${remotePort}: ${remoteAddr}`,
                        pid, category: 'c2_communication', mitre: 'T1571',
                        timestamp: new Date().toISOString()
                    });
                }

                // High ephemeral port outbound (>49152) to non-standard remote port
                if (remotePort > 49152 && !SAFE_PORTS.has(remotePort)) {
                    anomalies.push({
                        type: 'HIGH_PORT_OUTBOUND',
                        severity: 'MEDIUM',
                        description: `High ephemeral port connection: ${remoteAddr} [PID:${pid}]`,
                        pid, category: 'network_anomaly', mitre: 'T1571',
                        timestamp: new Date().toISOString()
                    });
                }
            }

            if (state === 'LISTENING') {
                listening.push({ localPort, pid });

                // New listener detection (after baseline period)
                if (baselineState.baselineLocked && !baselineState.listeningPorts.has(localPort)) {
                    anomalies.push({
                        type: 'NEW_LISTENING_PORT',
                        severity: 'HIGH',
                        description: `New listener on port ${localPort} (not in baseline) [PID:${pid}]`,
                        pid, category: 'persistence', mitre: 'T1543',
                        timestamp: new Date().toISOString()
                    });
                }

                // Privileged port listener
                if (localPort < 1024 && ![80, 135, 139, 443, 445, 902].includes(localPort)) {
                    anomalies.push({
                        type: 'PRIVILEGED_PORT_LISTEN',
                        severity: 'HIGH',
                        description: `Process listening on privileged port ${localPort} [PID:${pid}]`,
                        pid, category: 'persistence', mitre: 'T1543',
                        timestamp: new Date().toISOString()
                    });
                }
            }
        }

        // C2 beacon pattern: multiple connections to same external IP
        for (const [ip, count] of externalIPs) {
            if (count >= 3) {
                anomalies.push({
                    type: 'POTENTIAL_C2_BEACON',
                    severity: 'HIGH',
                    description: `${count} connections to external IP ${ip} — possible C2 beaconing`,
                    category: 'c2_communication', mitre: 'T1071',
                    timestamp: new Date().toISOString()
                });
            }
        }

        // Update baseline
        if (!baselineState.baselineLocked) {
            for (const l of listening) baselineState.listeningPorts.add(l.localPort);
            baselineState.connectionCount.push(established.length);
            baselineState.scansSinceStart++;
            if (baselineState.scansSinceStart >= 5) {
                baselineState.baselineLocked = true;
                console.log(`[RTA] Baseline locked: ${baselineState.listeningPorts.size} ports, avg ${Math.round(baselineState.connectionCount.reduce((a, b) => a + b, 0) / baselineState.connectionCount.length)} connections`);
            }
        }

        return anomalies;
    } catch (e) {
        return [];
    }
}

// ── PROCESS ANALYSIS (deep) ──
async function analyzeProcesses() {
    try {
        const anomalies = [];
        const raw = await execAsync('tasklist /fo csv /nh', { timeout: 5000 });
        const lines = raw.split('\n').filter(l => l.trim() && l.startsWith('"'));
        
        const processNames = new Map(); // name → count (for duplicate detection)

        for (const line of lines) {
            const cols = line.match(/"([^"]*)"/g)?.map(c => c.replace(/"/g, '')) || [];
            const procName = (cols[0] || '').toLowerCase();
            const pid = cols[1];
            const memory = parseInt((cols[4] || '0').replace(/[^0-9]/g, '')) || 0;

            // Count process instances
            processNames.set(procName, (processNames.get(procName) || 0) + 1);

            // Signature matching
            for (const [signature, threat] of Object.entries(THREAT_SIGNATURES)) {
                if (procName.includes(signature.toLowerCase())) {
                    anomalies.push({
                        type: 'THREAT_SIGNATURE_MATCH',
                        severity: threat.severity,
                        description: `${threat.description}: ${procName}`,
                        process: procName, pid,
                        category: threat.category, mitre: threat.mitre,
                        timestamp: new Date().toISOString()
                    });
                }
            }

            // Unusual memory (>500MB for non-standard processes)
            const highMemOK = ['chrome', 'firefox', 'msedge', 'java', 'python', 'node', 'code', 
                'devenv', 'outlook', 'teams', 'slack', 'ollama', 'explorer', 'dwm', 'system'];
            if (memory > 500000 && !highMemOK.some(n => procName.includes(n))) {
                anomalies.push({
                    type: 'UNUSUAL_MEMORY_USAGE',
                    severity: 'MEDIUM',
                    description: `High memory: ${procName} using ${Math.round(memory / 1024)}MB [PID:${pid}]`,
                    process: procName, pid, category: 'resource_anomaly',
                    timestamp: new Date().toISOString()
                });
            }

            // New process detection (after baseline)
            if (baselineState.baselineLocked && !baselineState.knownProcesses.has(procName)) {
                anomalies.push({
                    type: 'NEW_PROCESS_DETECTED',
                    severity: 'LOW',
                    description: `New process not in baseline: ${procName} [PID:${pid}]`,
                    process: procName, pid, category: 'anomaly_detection',
                    timestamp: new Date().toISOString()
                });
            }

            // Update baseline
            if (!baselineState.baselineLocked) {
                baselineState.knownProcesses.add(procName);
            }
        }

        // Process masquerading detection — system processes running multiple instances
        const criticalSingletons = ['lsass.exe', 'csrss.exe', 'services.exe', 'winlogon.exe', 'smss.exe'];
        for (const proc of criticalSingletons) {
            const count = processNames.get(proc) || 0;
            if (count > 2) { // Some may have 2 legitimately
                anomalies.push({
                    type: 'PROCESS_MASQUERADING',
                    severity: 'CRITICAL',
                    description: `${count} instances of ${proc} — possible process masquerading`,
                    process: proc, category: 'defense_evasion', mitre: 'T1036',
                    timestamp: new Date().toISOString()
                });
            }
        }

        return anomalies;
    } catch (e) {
        return [];
    }
}

// ── COMMAND LINE ANALYSIS ──
async function analyzeCommandLines() {
    try {
        const anomalies = [];
        const raw = await execAsync(
            'powershell -NoProfile -Command "Get-CimInstance Win32_Process | Select-Object ProcessId,Name,CommandLine | Where-Object { $_.CommandLine -ne $null } | ConvertTo-Csv -NoTypeInformation" 2>nul',
            { timeout: 8000 }
        );
        if (!raw) return [];

        const lines = raw.split('\n').filter(l => l.trim() && !l.startsWith('"ProcessId"'));
        const suspiciousPatterns = [
            { pattern: /powershell.*-enc/i, severity: 'HIGH', desc: 'Encoded PowerShell', mitre: 'T1027' },
            { pattern: /powershell.*-nop.*-w\s*h/i, severity: 'HIGH', desc: 'Hidden PowerShell window', mitre: 'T1059.001' },
            { pattern: /invoke-expression|iex\s*\(/i, severity: 'HIGH', desc: 'PowerShell injection (IEX)', mitre: 'T1059.001' },
            { pattern: /downloadstring|invoke-webrequest|wget|curl/i, severity: 'HIGH', desc: 'Remote download in cmdline', mitre: 'T1105' },
            { pattern: /certutil.*-urlcache/i, severity: 'HIGH', desc: 'CertUtil download cradle', mitre: 'T1105' },
            { pattern: /bitsadmin.*\/transfer/i, severity: 'HIGH', desc: 'BitsAdmin download', mitre: 'T1197' },
            { pattern: /reg\s+save\s+hklm\\sam/i, severity: 'CRITICAL', desc: 'SAM database dump', mitre: 'T1003.002' },
            { pattern: /vssadmin.*delete\s+shadows/i, severity: 'CRITICAL', desc: 'Shadow copy deletion (ransomware)', mitre: 'T1490' },
            { pattern: /wmic.*shadowcopy.*delete/i, severity: 'CRITICAL', desc: 'WMIC shadow deletion', mitre: 'T1490' },
            { pattern: /net\s+user\s+.*\/add/i, severity: 'HIGH', desc: 'New user account creation', mitre: 'T1136.001' },
            { pattern: /netsh.*firewall.*off|advfirewall.*state\s+off/i, severity: 'CRITICAL', desc: 'Firewall disabled', mitre: 'T1562.004' },
            { pattern: /schtasks\s+\/create/i, severity: 'MEDIUM', desc: 'Scheduled task persistence', mitre: 'T1053.005' },
            { pattern: /mshta\s+(http|javascript|vbscript)/i, severity: 'HIGH', desc: 'MSHTA script execution', mitre: 'T1218.005' },
            { pattern: /base64/i, severity: 'MEDIUM', desc: 'Base64 encoding in command', mitre: 'T1027' },
        ];

        for (const line of lines) {
            const cols = line.match(/"([^"]*)"/g)?.map(c => c.replace(/"/g, '')) || [];
            const pid = cols[0] || '';
            const name = cols[1] || '';
            const cmdline = cols[2] || '';
            if (!cmdline || cmdline.length < 10) continue;

            for (const { pattern, severity, desc, mitre } of suspiciousPatterns) {
                if (pattern.test(cmdline)) {
                    anomalies.push({
                        type: 'SUSPICIOUS_CMDLINE',
                        severity,
                        description: `${desc}: ${name} [PID:${pid}]`,
                        process: name, pid, cmdline: cmdline.substring(0, 200),
                        category: 'command_analysis', mitre,
                        timestamp: new Date().toISOString()
                    });
                }
            }
        }

        return anomalies;
    } catch (e) {
        return [];
    }
}

// ── SCHEDULED TASK ANALYSIS ──
async function analyzeScheduledTasks() {
    try {
        const anomalies = [];
        const raw = await execAsync('schtasks /query /fo csv /nh 2>nul', { timeout: 5000 });
        if (!raw) return [];

        const lines = raw.split('\n').filter(l => l.trim() && l.startsWith('"'));
        const suspiciousKeywords = ['powershell', 'cmd', 'temp', 'appdata', 'downloads', 'http', 
            'certutil', 'bitsadmin', 'mshta', 'regsvr32', 'rundll32', 'wscript', 'cscript'];

        for (const line of lines) {
            const cols = line.match(/"([^"]*)"/g)?.map(c => c.replace(/"/g, '')) || [];
            const taskName = (cols[0] || '').toLowerCase();
            const nextRun = cols[1] || '';
            const status = cols[2] || '';

            for (const keyword of suspiciousKeywords) {
                if (taskName.includes(keyword)) {
                    anomalies.push({
                        type: 'SUSPICIOUS_SCHEDULED_TASK',
                        severity: 'MEDIUM',
                        description: `Suspicious scheduled task: ${cols[0]} (Status: ${status})`,
                        taskName: cols[0], nextRun, category: 'persistence', mitre: 'T1053.005',
                        timestamp: new Date().toISOString()
                    });
                    break;
                }
            }
        }

        return anomalies;
    } catch (e) {
        return [];
    }
}

// ── SERVICE ANALYSIS ──
async function analyzeServices() {
    try {
        const anomalies = [];
        const raw = await execAsync(
            'powershell -NoProfile -Command "Get-WmiObject Win32_Service | Where-Object { $_.State -eq \'Running\' } | Select-Object Name,PathName,StartMode | ConvertTo-Csv -NoTypeInformation" 2>nul',
            { timeout: 8000 }
        );
        if (!raw) return [];

        const lines = raw.split('\n').filter(l => l.trim() && !l.startsWith('"Name"'));
        const suspiciousPaths = ['appdata', 'temp', 'downloads', 'users\\public', 'programdata'];

        for (const line of lines) {
            const cols = line.match(/"([^"]*)"/g)?.map(c => c.replace(/"/g, '')) || [];
            const name = cols[0] || '';
            const pathName = (cols[1] || '').toLowerCase();

            // Service running from unusual path
            for (const sp of suspiciousPaths) {
                if (pathName.includes(sp)) {
                    anomalies.push({
                        type: 'SUSPICIOUS_SERVICE_PATH',
                        severity: 'HIGH',
                        description: `Service "${name}" running from suspicious path: ${cols[1]?.substring(0, 100)}`,
                        service: name, category: 'persistence', mitre: 'T1543.003',
                        timestamp: new Date().toISOString()
                    });
                    break;
                }
            }

            // Unquoted service path (privilege escalation vector)
            if (pathName && !pathName.startsWith('"') && pathName.includes(' ') && pathName.includes('\\')) {
                anomalies.push({
                    type: 'UNQUOTED_SERVICE_PATH',
                    severity: 'MEDIUM',
                    description: `Unquoted service path (privesc risk): ${name}`,
                    service: name, category: 'privesc', mitre: 'T1574.009',
                    timestamp: new Date().toISOString()
                });
            }
        }

        return anomalies;
    } catch (e) {
        return [];
    }
}

// ── FILE SYSTEM ANALYSIS ──
async function analyzeFileSystem() {
    try {
        const anomalies = [];
        const tempDirs = [
            process.env.TEMP || 'C:\\Users\\Public\\Temp',
            'C:\\Windows\\Temp'
        ];

        for (const dir of tempDirs) {
            try {
                const files = await execAsync(`dir "${dir}" /b 2>nul`, { timeout: 3000 });
                const suspiciousExts = ['.exe', '.dll', '.ps1', '.bat', '.cmd', '.vbs', '.js', '.hta', '.scr'];
                const suspiciousFiles = files.split('\n').filter(f => {
                    const fl = f.trim().toLowerCase();
                    return suspiciousExts.some(ext => fl.endsWith(ext));
                });

                if (suspiciousFiles.length > 0) {
                    anomalies.push({
                        type: 'SUSPICIOUS_TEMP_FILES',
                        severity: suspiciousFiles.some(f => f.toLowerCase().endsWith('.exe') || f.toLowerCase().endsWith('.dll')) ? 'HIGH' : 'MEDIUM',
                        description: `${suspiciousFiles.length} executable(s) in ${dir}`,
                        files: suspiciousFiles.slice(0, 10).map(f => f.trim()),
                        category: 'staging', mitre: 'T1074',
                        timestamp: new Date().toISOString()
                    });
                }
            } catch (_) {}
        }

        // Check for recently modified executables in user profile
        try {
            const recentExe = await execAsync(
                `powershell -NoProfile -Command "Get-ChildItem -Path $env:USERPROFILE\\Downloads,$env:USERPROFILE\\Desktop -Filter *.exe -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -gt (Get-Date).AddHours(-1) } | Select-Object Name,FullName | ConvertTo-Csv -NoTypeInformation" 2>nul`,
                { timeout: 5000 }
            );
            if (recentExe) {
                const recentFiles = recentExe.split('\n').filter(l => l.trim() && !l.startsWith('"Name"'));
                if (recentFiles.length > 0) {
                    anomalies.push({
                        type: 'RECENT_EXE_DOWNLOAD',
                        severity: 'MEDIUM',
                        description: `${recentFiles.length} new executable(s) in Downloads/Desktop in the last hour`,
                        category: 'delivery', mitre: 'T1105',
                        timestamp: new Date().toISOString()
                    });
                }
            }
        } catch (_) {}

        return anomalies;
    } catch (e) {
        return [];
    }
}

// ── NETWORK INTERFACE ANALYSIS ──
function analyzeNetworkInterfaces() {
    const anomalies = [];
    try {
        const interfaces = os.networkInterfaces();
        
        for (const [name, addrs] of Object.entries(interfaces)) {
            const activeAddrs = addrs.filter(a => !a.internal);
            const nameLower = name.toLowerCase();

            // Detect VPN, TAP, tunnel interfaces
            if (nameLower.includes('vpn') || nameLower.includes('tap') || nameLower.includes('tun') || 
                nameLower.includes('wg') || nameLower.includes('wireguard')) {
                const ip = activeAddrs.find(a => a.family === 'IPv4')?.address;
                anomalies.push({
                    type: 'TUNNEL_INTERFACE',
                    severity: 'MEDIUM',
                    description: `VPN/Tunnel interface: ${name} (${ip || 'no IP'})`,
                    interface: name, category: 'network_change', mitre: 'T1572',
                    timestamp: new Date().toISOString()
                });
            }
        }
    } catch (_) {}
    return anomalies;
}

// ── SYSTEM METRICS ANALYSIS ──
function analyzeSystemMetrics() {
    const anomalies = [];
    try {
        const cpus = os.cpus();
        const totalMem = os.totalmem();
        const freeMem = os.freemem();
        const usedMemPercent = ((totalMem - freeMem) / totalMem * 100);
        
        let totalIdle = 0, totalTick = 0;
        for (const cpu of cpus) {
            for (const type in cpu.times) totalTick += cpu.times[type];
            totalIdle += cpu.times.idle;
        }
        const cpuPercent = 100 - (totalIdle / totalTick * 100);

        if (cpuPercent > 85) {
            anomalies.push({
                type: 'HIGH_CPU_USAGE',
                severity: 'HIGH',
                description: `CPU spike: ${cpuPercent.toFixed(1)}% — possible cryptominer or brute-force`,
                value: cpuPercent.toFixed(1), category: 'resource_anomaly', mitre: 'T1496',
                timestamp: new Date().toISOString()
            });
        }

        if (usedMemPercent > 92) {
            anomalies.push({
                type: 'HIGH_MEMORY_USAGE',
                severity: 'HIGH',
                description: `Memory pressure: ${usedMemPercent.toFixed(1)}% — possible memory-resident malware`,
                value: usedMemPercent.toFixed(1), category: 'resource_anomaly',
                timestamp: new Date().toISOString()
            });
        }
    } catch (_) {}
    return anomalies;
}

// ── REGISTRY PERSISTENCE CHECK ──
async function analyzeRegistryPersistence() {
    try {
        const anomalies = [];
        const regPaths = [
            'HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run',
            'HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run',
            'HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce'
        ];

        for (const regPath of regPaths) {
            try {
                const raw = await execAsync(`reg query "${regPath}" 2>nul`, { timeout: 3000 });
                if (!raw) continue;
                const lines = raw.split('\n').filter(l => l.trim() && l.includes('REG_'));
                
                for (const line of lines) {
                    const lower = line.toLowerCase();
                    const suspiciousIndicators = ['powershell', 'cmd', 'temp', 'appdata\\local\\temp', 
                        'downloads', 'public', 'certutil', 'mshta', 'wscript', 'cscript'];
                    
                    for (const indicator of suspiciousIndicators) {
                        if (lower.includes(indicator)) {
                            anomalies.push({
                                type: 'SUSPICIOUS_REGISTRY_PERSISTENCE',
                                severity: 'HIGH',
                                description: `Suspicious autorun entry in ${regPath}: ${line.trim().substring(0, 120)}`,
                                category: 'persistence', mitre: 'T1547.001',
                                timestamp: new Date().toISOString()
                            });
                            break;
                        }
                    }
                }
            } catch (_) {}
        }

        return anomalies;
    } catch (e) {
        return [];
    }
}

// ── DNS CACHE ANALYSIS ──
async function analyzeDnsCache() {
    try {
        const anomalies = [];
        const raw = await execAsync('powershell -NoProfile -Command "Get-DnsClientCache | Select-Object Entry,Type,Data | ConvertTo-Csv -NoTypeInformation" 2>nul', { timeout: 6000 });
        if (!raw) return [];

        const lines = raw.split('\n').filter(l => l.trim() && !l.startsWith('"Entry"'));
        const suspiciousTLDs = ['.xyz', '.top', '.buzz', '.tk', '.ml', '.ga', '.cf', '.gq', '.pw', '.cc', '.ws', '.su', '.onion'];
        const suspiciousPatterns = [/^[a-z0-9]{20,}\./i, /\d{1,3}-\d{1,3}-\d{1,3}-\d{1,3}/, /dga|c2|beacon|exploit|payload|malware/i];
        const dnsEntries = new Map(); // domain → count

        for (const line of lines) {
            const cols = line.match(/"([^"]*)"/g)?.map(c => c.replace(/"/g, '')) || [];
            const domain = (cols[0] || '').toLowerCase();
            if (!domain || domain.length < 4) continue;

            dnsEntries.set(domain, (dnsEntries.get(domain) || 0) + 1);

            // Suspicious TLD check
            for (const tld of suspiciousTLDs) {
                if (domain.endsWith(tld)) {
                    anomalies.push({
                        type: 'SUSPICIOUS_DNS_TLD',
                        severity: 'MEDIUM',
                        description: `DNS lookup to suspicious TLD: ${domain}`,
                        domain, category: 'dns_anomaly', mitre: 'T1071.004',
                        timestamp: new Date().toISOString()
                    });
                    break;
                }
            }

            // DGA-like domain detection (high entropy, long random strings)
            for (const pat of suspiciousPatterns) {
                if (pat.test(domain)) {
                    anomalies.push({
                        type: 'DGA_DOMAIN_DETECTED',
                        severity: 'HIGH',
                        description: `Possible DGA/algorithmically-generated domain: ${domain}`,
                        domain, category: 'c2_communication', mitre: 'T1568.002',
                        timestamp: new Date().toISOString()
                    });
                    break;
                }
            }
        }

        // Excessive unique DNS lookups (reconnaissance/exfiltration)
        if (dnsEntries.size > 200) {
            anomalies.push({
                type: 'EXCESSIVE_DNS_LOOKUPS',
                severity: 'MEDIUM',
                description: `${dnsEntries.size} unique DNS entries cached — possible DNS tunneling/recon`,
                category: 'exfiltration', mitre: 'T1048.003',
                timestamp: new Date().toISOString()
            });
        }

        return anomalies;
    } catch (e) {
        return [];
    }
}

// ── WMI EVENT SUBSCRIPTION PERSISTENCE ──
async function analyzeWmiPersistence() {
    try {
        const anomalies = [];

        // Check for WMI event subscriptions (common APT persistence)
        const consumers = await execAsync(
            'powershell -NoProfile -Command "Get-WMIObject -Namespace root\\Subscription -Class __EventConsumer -ErrorAction SilentlyContinue | Select-Object Name,__CLASS | ConvertTo-Csv -NoTypeInformation" 2>nul',
            { timeout: 6000 }
        );
        if (consumers) {
            const lines = consumers.split('\n').filter(l => l.trim() && !l.startsWith('"Name"'));
            for (const line of lines) {
                const cols = line.match(/"([^"]*)"/g)?.map(c => c.replace(/"/g, '')) || [];
                const name = cols[0] || '';
                const cls = cols[1] || '';
                if (cls.includes('CommandLineEventConsumer') || cls.includes('ActiveScriptEventConsumer')) {
                    anomalies.push({
                        type: 'WMI_PERSISTENCE',
                        severity: 'CRITICAL',
                        description: `WMI event subscription persistence: ${name} (${cls})`,
                        category: 'persistence', mitre: 'T1546.003',
                        timestamp: new Date().toISOString()
                    });
                }
            }
        }

        // Check for WMI filters bound to consumers
        const bindings = await execAsync(
            'powershell -NoProfile -Command "Get-WMIObject -Namespace root\\Subscription -Class __FilterToConsumerBinding -ErrorAction SilentlyContinue | Measure-Object | Select-Object Count | ConvertTo-Csv -NoTypeInformation" 2>nul',
            { timeout: 5000 }
        );
        if (bindings) {
            const match = bindings.match(/"(\d+)"/);
            const count = parseInt(match?.[1] || '0');
            if (count > 0) {
                anomalies.push({
                    type: 'WMI_BINDING_DETECTED',
                    severity: 'HIGH',
                    description: `${count} active WMI filter-to-consumer binding(s) — persistence mechanism`,
                    category: 'persistence', mitre: 'T1546.003',
                    timestamp: new Date().toISOString()
                });
            }
        }

        return anomalies;
    } catch (e) {
        return [];
    }
}

// ── PARENT-CHILD PROCESS ANOMALY DETECTION ──
async function analyzeProcessRelationships() {
    try {
        const anomalies = [];
        const raw = await execAsync(
            'powershell -NoProfile -Command "Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,Name | ConvertTo-Csv -NoTypeInformation" 2>nul',
            { timeout: 8000 }
        );
        if (!raw) return [];

        const lines = raw.split('\n').filter(l => l.trim() && !l.startsWith('"ProcessId"'));
        const processes = new Map(); // pid → {name, ppid}

        for (const line of lines) {
            const cols = line.match(/"([^"]*)"/g)?.map(c => c.replace(/"/g, '')) || [];
            const pid = cols[0] || '';
            const ppid = cols[1] || '';
            const name = (cols[2] || '').toLowerCase();
            processes.set(pid, { name, ppid });
        }

        // Suspicious parent-child relationships (MITRE T1055, T1059)
        const suspiciousChains = [
            { parent: 'winword.exe', children: ['powershell.exe', 'cmd.exe', 'wscript.exe', 'cscript.exe', 'mshta.exe'], desc: 'Office macro spawning shell', mitre: 'T1204.002' },
            { parent: 'excel.exe', children: ['powershell.exe', 'cmd.exe', 'wscript.exe', 'mshta.exe'], desc: 'Excel macro spawning shell', mitre: 'T1204.002' },
            { parent: 'outlook.exe', children: ['powershell.exe', 'cmd.exe'], desc: 'Outlook spawning shell (phishing)', mitre: 'T1566.001' },
            { parent: 'svchost.exe', children: ['powershell.exe', 'cmd.exe', 'mshta.exe'], desc: 'svchost spawning suspicious child', mitre: 'T1055' },
            { parent: 'explorer.exe', children: ['powershell.exe', 'certutil.exe', 'bitsadmin.exe', 'mshta.exe'], desc: 'Explorer spawning LOLBin', mitre: 'T1218' },
            { parent: 'wmiprvse.exe', children: ['powershell.exe', 'cmd.exe'], desc: 'WMI lateral movement detected', mitre: 'T1047' },
            { parent: 'w3wp.exe', children: ['powershell.exe', 'cmd.exe'], desc: 'IIS webshell activity', mitre: 'T1505.003' },
            { parent: 'sqlservr.exe', children: ['powershell.exe', 'cmd.exe', 'xp_cmdshell'], desc: 'SQL Server command execution', mitre: 'T1505' },
        ];

        for (const [pid, proc] of processes) {
            const parentProc = processes.get(proc.ppid);
            if (!parentProc) continue;

            for (const chain of suspiciousChains) {
                if (parentProc.name === chain.parent && chain.children.some(c => proc.name === c)) {
                    anomalies.push({
                        type: 'SUSPICIOUS_PROCESS_CHAIN',
                        severity: 'CRITICAL',
                        description: `${chain.desc}: ${parentProc.name} → ${proc.name} [PID:${pid}]`,
                        process: proc.name, pid,
                        parentProcess: parentProc.name, parentPid: proc.ppid,
                        category: 'execution', mitre: chain.mitre,
                        timestamp: new Date().toISOString()
                    });
                }
            }
        }

        // Detect orphaned processes (parent PID doesn't exist — possible injection)
        let orphanCount = 0;
        for (const [pid, proc] of processes) {
            if (proc.ppid && proc.ppid !== '0' && proc.ppid !== '4' && !processes.has(proc.ppid)) {
                orphanCount++;
            }
        }
        if (orphanCount > 20) {
            anomalies.push({
                type: 'EXCESSIVE_ORPHANED_PROCESSES',
                severity: 'MEDIUM',
                description: `${orphanCount} orphaned processes detected (parent PID missing) — possible process hollowing`,
                category: 'defense_evasion', mitre: 'T1055.012',
                timestamp: new Date().toISOString()
            });
        }

        return anomalies;
    } catch (e) {
        return [];
    }
}

// ── STARTUP FOLDER ANALYSIS ──
async function analyzeStartupFolders() {
    try {
        const anomalies = [];
        const startupPaths = [
            `${process.env.APPDATA || ''}\\Microsoft\\Windows\\Start Menu\\Programs\\Startup`,
            'C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\Startup'
        ];

        for (const folder of startupPaths) {
            if (!folder) continue;
            try {
                const files = await execAsync(`dir "${folder}" /b 2>nul`, { timeout: 3000 });
                if (!files || !files.trim()) continue;

                const items = files.split('\n').filter(f => f.trim());
                const suspiciousExts = ['.exe', '.bat', '.cmd', '.vbs', '.js', '.ps1', '.hta', '.scr', '.pif', '.lnk'];

                for (const item of items) {
                    const lower = item.trim().toLowerCase();
                    const isSuspicious = suspiciousExts.some(ext => lower.endsWith(ext));
                    if (isSuspicious) {
                        anomalies.push({
                            type: 'STARTUP_PERSISTENCE',
                            severity: lower.endsWith('.exe') || lower.endsWith('.scr') ? 'HIGH' : 'MEDIUM',
                            description: `Startup folder item: ${item.trim()} in ${folder.includes('ProgramData') ? 'All Users' : 'Current User'}`,
                            file: item.trim(), category: 'persistence', mitre: 'T1547.001',
                            timestamp: new Date().toISOString()
                        });
                    }
                }
            } catch (_) {}
        }

        return anomalies;
    } catch (e) {
        return [];
    }
}

// ── NAMED PIPE ANALYSIS (C2 communication channel) ──
async function analyzeNamedPipes() {
    try {
        const anomalies = [];
        const raw = await execAsync(
            'powershell -NoProfile -Command "[System.IO.Directory]::GetFiles(\'\\\\.\\pipe\\\') | ForEach-Object { $_.Replace(\'\\\\.\\pipe\\\',\'\') }" 2>nul',
            { timeout: 5000 }
        );
        if (!raw) return [];

        const pipes = raw.split('\n').filter(l => l.trim());
        const suspiciousPipes = [
            /msagent_/i, /postex_/i, /status_/i, /msse-/i, /MSSE-/i, /beacon/i,
            /cobaltstrike/i, /meterpreter/i, /implant/i,
            /pivot/i, /tunnel/i, /socks/i, /evil/i
        ];
        // Legitimate pipes to exclude (VS Code, PowerShell host, etc.)
        const safePatterns = [/^PSHost\./i, /^dotnet-diagnostic/i, /^crashpad/i, /^mojo\./i, /^chrome\./i, /^npm/i, /^GoogleUpdate/i];

        for (const pipe of pipes) {
            const pipeName = pipe.trim();
            if (safePatterns.some(p => p.test(pipeName))) continue;
            for (const pattern of suspiciousPipes) {
                if (pattern.test(pipeName)) {
                    anomalies.push({
                        type: 'SUSPICIOUS_NAMED_PIPE',
                        severity: 'HIGH',
                        description: `Suspicious named pipe detected: ${pipeName}`,
                        pipe: pipeName, category: 'c2_communication', mitre: 'T1570',
                        timestamp: new Date().toISOString()
                    });
                    break;
                }
            }
        }

        return anomalies;
    } catch (e) {
        return [];
    }
}

// ═══════════════════════════════════════════════════════════
// THREAT CORRELATION ENGINE — composite risk scoring
// ═══════════════════════════════════════════════════════════
const SEVERITY_WEIGHTS = { CRITICAL: 25, HIGH: 10, MEDIUM: 4, LOW: 1 };
const CATEGORY_MULTIPLIERS = {
    credential_theft: 3.0, c2_communication: 2.8, lateral_movement: 2.5,
    exploitation: 2.5, reverse_shell: 2.5, persistence: 2.0, execution: 2.0,
    defense_evasion: 1.8, privesc: 1.8, exfiltration: 1.5, dns_anomaly: 1.3,
    resource_anomaly: 1.0, network_anomaly: 1.0, anomaly_detection: 0.8
};

function computeThreatScore(threats) {
    if (threats.length === 0) return { score: 0, level: 'NOMINAL', breakdown: {} };

    const categoryScores = {};
    let rawScore = 0;

    for (const t of threats) {
        const weight = SEVERITY_WEIGHTS[t.severity] || 1;
        const mult = CATEGORY_MULTIPLIERS[t.category] || 1.0;
        const pts = weight * mult;
        rawScore += pts;
        const cat = t.category || 'unknown';
        categoryScores[cat] = (categoryScores[cat] || 0) + pts;
    }

    // Normalize: 0-100 scale (100 = under active attack)
    const score = Math.min(100, Math.round(rawScore));
    const level = score >= 75 ? 'CRITICAL' : score >= 50 ? 'HIGH' : score >= 25 ? 'ELEVATED' : score >= 10 ? 'GUARDED' : 'NOMINAL';

    // Kill chain stage detection
    const killChain = [];
    const cats = new Set(threats.map(t => t.category));
    if (cats.has('recon') || cats.has('dns_anomaly')) killChain.push('RECONNAISSANCE');
    if (cats.has('exploitation') || cats.has('delivery')) killChain.push('WEAPONIZATION');
    if (cats.has('execution') || cats.has('lolbin')) killChain.push('EXPLOITATION');
    if (cats.has('persistence') || cats.has('privesc')) killChain.push('INSTALLATION');
    if (cats.has('c2_communication') || cats.has('reverse_shell') || cats.has('tunneling')) killChain.push('C2');
    if (cats.has('lateral_movement')) killChain.push('LATERAL MOVEMENT');
    if (cats.has('exfiltration') || cats.has('credential_theft')) killChain.push('EXFILTRATION');
    if (cats.has('encryption') || cats.has('resource_theft')) killChain.push('IMPACT');

    // MITRE coverage
    const mitreTechniques = new Set(threats.filter(t => t.mitre).map(t => t.mitre));

    return {
        score,
        level,
        totalFindings: threats.length,
        criticalCount: threats.filter(t => t.severity === 'CRITICAL').length,
        highCount: threats.filter(t => t.severity === 'HIGH').length,
        mediumCount: threats.filter(t => t.severity === 'MEDIUM').length,
        lowCount: threats.filter(t => t.severity === 'LOW').length,
        killChain,
        mitreCoverage: mitreTechniques.size,
        mitreTechniques: Array.from(mitreTechniques),
        categoryBreakdown: categoryScores,
        timestamp: new Date().toISOString()
    };
}

// ── MASTER ANALYSIS — 14 parallel analysis vectors ──
// Fast vectors (netstat/tasklist/dir) — no cache, run every cycle
// Slow vectors (Get-CimInstance/Get-WmiObject/Get-DnsClientCache/pipes) — cached 30s
const _cachedCommandLines   = cachedAnalysis('cmdLines',   analyzeCommandLines,         30000);
const _cachedServices       = cachedAnalysis('services',   analyzeServices,             30000);
const _cachedDnsCache       = cachedAnalysis('dns',        analyzeDnsCache,             30000);
const _cachedWmiPersistence = cachedAnalysis('wmi',        analyzeWmiPersistence,       30000);
const _cachedProcessChains  = cachedAnalysis('chains',     analyzeProcessRelationships, 30000);
const _cachedNamedPipes     = cachedAnalysis('pipes',      analyzeNamedPipes,           30000);

async function runRealTimeAnalysis() {
    const [
        netAnomalies, procAnomalies, cmdAnomalies, fsAnomalies,
        taskAnomalies, svcAnomalies, regAnomalies,
        dnsAnomalies, wmiAnomalies, chainAnomalies, startupAnomalies, pipeAnomalies
    ] = await Promise.all([
        analyzeNetworkConnections(),   // fast — netstat
        analyzeProcesses(),            // fast — tasklist
        _cachedCommandLines(),         // SLOW — Get-CimInstance
        analyzeFileSystem(),           // fast — dir
        analyzeScheduledTasks(),       // fast — schtasks
        _cachedServices(),             // SLOW — Get-WmiObject
        analyzeRegistryPersistence(),  // fast — reg query
        _cachedDnsCache(),             // SLOW — Get-DnsClientCache
        _cachedWmiPersistence(),       // SLOW — WMI event subscriptions
        _cachedProcessChains(),        // SLOW — Get-CimInstance parent-child
        analyzeStartupFolders(),       // fast — dir
        _cachedNamedPipes()            // SLOW — \\.\pipe enumeration
    ]);
    
    const threats = [
        ...netAnomalies,
        ...procAnomalies,
        ...cmdAnomalies,
        ...fsAnomalies,
        ...taskAnomalies,
        ...svcAnomalies,
        ...regAnomalies,
        ...dnsAnomalies,
        ...wmiAnomalies,
        ...chainAnomalies,
        ...startupAnomalies,
        ...pipeAnomalies,
        ...analyzeNetworkInterfaces(),
        ...analyzeSystemMetrics()
    ];
    
    // Deduplicate by type+description
    const severityOrder = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };
    const unique = new Map();
    for (const threat of threats) {
        const key = `${threat.type}-${threat.description}`;
        if (!unique.has(key)) unique.set(key, threat);
    }
    
    return Array.from(unique.values()).sort((a, b) => 
        (severityOrder[a.severity] || 3) - (severityOrder[b.severity] || 3)
    );
}

async function getTopThreats(limit = 20) {
    const allThreats = await runRealTimeAnalysis();
    return allThreats.slice(0, limit);
}

// Cache full analysis result so getThreatAssessment doesn't re-run the vectors
let _lastFullResult = null;
let _lastFullTs = 0;

async function getThreatAssessment() {
    const now = Date.now();
    let allThreats;
    if (_lastFullResult && (now - _lastFullTs) < 5000) {
        allThreats = _lastFullResult;
    } else {
        allThreats = await runRealTimeAnalysis();
        _lastFullResult = allThreats;
        _lastFullTs = now;
    }
    return {
        threats: allThreats.slice(0, 30),
        assessment: computeThreatScore(allThreats)
    };
}

module.exports = {
    runRealTimeAnalysis,
    getTopThreats,
    getThreatAssessment,
    computeThreatScore,
    analyzeNetworkConnections,
    analyzeProcesses,
    analyzeCommandLines,
    analyzeFileSystem,
    analyzeScheduledTasks,
    analyzeServices,
    analyzeRegistryPersistence,
    analyzeDnsCache,
    analyzeWmiPersistence,
    analyzeProcessRelationships,
    analyzeStartupFolders,
    analyzeNamedPipes,
    analyzeNetworkInterfaces,
    analyzeSystemMetrics,
    THREAT_SIGNATURES
};
