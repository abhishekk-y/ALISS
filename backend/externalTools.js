const { spawn, exec } = require('child_process');
const path = require('path');

function execToolAsync(cmd, opts = {}) {
    return new Promise((resolve, reject) => {
        exec(cmd, { encoding: 'utf8', windowsHide: true, maxBuffer: 10 * 1024 * 1024, ...opts }, (err, stdout, stderr) => {
            if (err) {
                // Some tools write to stderr but still succeed
                if (stdout && stdout.trim().length > 0) resolve(stdout);
                else reject(err);
            } else {
                resolve(stdout || '');
            }
        });
    });
}

// ═══════════════════════════════════════════════════════════
// EXTERNAL PENTESTING TOOLS INTEGRATION
// Real tools: Nmap, SQLMap, Burp Suite, Metasploit, Hydra, Aircrack-ng
// ═══════════════════════════════════════════════════════════

const tools = {
    // NETWORK SCANNING
    'nmap_basic': {
        name: 'Nmap - Basic Network Scan',
        category: 'NETWORK',
        description: 'Basic service/port discovery on target (with Native Python Fallback)',
        required: 'nmap',
        params: { target: { type: 'string', required: true, example: '192.168.1.0/24' } },
        run: async (params) => {
            const { target } = params;
            try {
                const output = await execToolAsync(`nmap -sV --top-ports 100 ${target}`, { timeout: 60000 });
                return { status: 'SUCCESS', output, timestamp: new Date().toISOString() };
            } catch (e) {
                try {
                    const pyPath = path.join(__dirname, 'python_tools', 'tiny_nmap.py');
                    const output = await execToolAsync(`py "${pyPath}" ${target}`, { timeout: 60000 });
                    return { status: 'SUCCESS', output: "⚠️ [NMAP NOT FOUND] USING NATIVE PYTHON PORT SCANNER FALLBACK:\n" + output, timestamp: new Date().toISOString() };
                } catch (pyErr) {
                    return { status: 'ERROR', error: "Both Nmap and Python Fallback failed: " + pyErr.message, hint: 'Ensure Nmap or Python is installed.' };
                }
            }
        }
    },

    'nmap_aggressive': {
        name: 'Nmap - Aggressive Scan',
        category: 'NETWORK',
        description: 'Full TCP/UDP scan with OS detection and script scanning',
        required: 'nmap',
        params: { target: { type: 'string', required: true, example: '192.168.1.1' } },
        run: async (params) => {
            const { target } = params;
            try {
                const output = await execToolAsync(`nmap -A -p- ${target}`, { timeout: 300000 });
                return { status: 'SUCCESS', output, timestamp: new Date().toISOString() };
            } catch (e) {
                return { status: 'ERROR', error: e.message };
            }
        }
    },

    'nmap_vuln': {
        name: 'Nmap - Vulnerability Scan',
        category: 'NETWORK',
        description: 'NSE vulnerability scanning scripts',
        required: 'nmap',
        params: { target: { type: 'string', required: true, example: '192.168.1.1' } },
        run: async (params) => {
            const { target } = params;
            try {
                const output = await execToolAsync(`nmap --script vuln ${target}`, { timeout: 120000 });
                return { status: 'SUCCESS', output, timestamp: new Date().toISOString() };
            } catch (e) {
                return { status: 'ERROR', error: e.message };
            }
        }
    },

    // WEB VULNERABILITY SCANNING
    'sqlmap_basic': {
        name: 'SQLMap - SQL Injection Testing',
        category: 'WEB',
        description: 'Automated SQL injection detection (with Native Python Fallback)',
        required: 'sqlmap',
        params: { url: { type: 'string', required: true, example: 'http://target.com/page.php?id=1' } },
        run: async (params) => {
            const { url } = params;
            try {
                const output = await execToolAsync(`sqlmap -u "${url}" --batch --dbs`, { timeout: 60000 });
                return { status: 'SUCCESS', output, timestamp: new Date().toISOString() };
            } catch (e) {
                try {
                    const pyPath = path.join(__dirname, 'python_tools', 'tiny_sqlmap.py');
                    const output = await execToolAsync(`py "${pyPath}" "${url}"`, { timeout: 60000 });
                    return { status: 'SUCCESS', output: "⚠️ [SQLMAP NOT FOUND] USING NATIVE PYTHON SQLI SCANNER FALLBACK:\n" + output, timestamp: new Date().toISOString() };
                } catch (pyErr) {
                    return { status: 'ERROR', error: "Both SQLMap and Python Fallback failed: " + pyErr.message, hint: 'Install SQLMap or Python.' };
                }
            }
        }
    },

    'sqlmap_full': {
        name: 'SQLMap - Full Database Dump',
        category: 'WEB',
        description: 'Extract full database from SQL injection vulnerability',
        required: 'sqlmap',
        params: { url: { type: 'string', required: true }, database: { type: 'string', required: false } },
        run: async (params) => {
            const { url, database } = params;
            try {
                const cmd = database
                    ? `sqlmap -u "${url}" --batch -D ${database} --dump`
                    : `sqlmap -u "${url}" --batch --dump-all`;
                const output = await execToolAsync(cmd, { timeout: 120000 });
                return { status: 'SUCCESS', output, timestamp: new Date().toISOString() };
            } catch (e) {
                return { status: 'ERROR', error: e.message };
            }
        }
    },

    // CREDENTIAL TESTING
    'hydra_http': {
        name: 'Hydra - HTTP Brute Force',
        category: 'CREDENTIAL',
        description: 'HTTP basic/form authentication brute force',
        required: 'hydra',
        params: {
            target: { type: 'string', required: true, example: 'http://target.com' },
            username: { type: 'string', required: false, default: 'admin' },
            wordlist: { type: 'string', required: false, default: '/path/to/wordlist.txt' }
        },
        run: async (params) => {
            const { target, username, wordlist } = params;
            try {
                const output = await execToolAsync(`hydra -l ${username} -P ${wordlist} -f ${target}`, { timeout: 120000 });
                return { status: 'SUCCESS', output, timestamp: new Date().toISOString() };
            } catch (e) {
                return { status: 'ERROR', error: e.message, hint: 'Install Hydra: apt-get install hydra' };
            }
        }
    },

    'hydra_ssh': {
        name: 'Hydra - SSH Brute Force',
        category: 'CREDENTIAL',
        description: 'SSH credential testing',
        required: 'hydra',
        params: {
            target: { type: 'string', required: true, example: 'target.com:22' },
            username: { type: 'string', required: false, default: 'root' },
            wordlist: { type: 'string', required: false, default: '/path/to/wordlist.txt' }
        },
        run: async (params) => {
            const { target, username, wordlist } = params;
            try {
                const output = await execToolAsync(`hydra -l ${username} -P ${wordlist} ssh://${target}`, { timeout: 120000 });
                return { status: 'SUCCESS', output, timestamp: new Date().toISOString() };
            } catch (e) {
                return { status: 'ERROR', error: e.message };
            }
        }
    },

    // EXPLOITATION
    'msfconsole': {
        name: 'Metasploit - Module Search',
        category: 'EXPLOIT',
        description: 'Search and list Metasploit exploit modules',
        required: 'msfconsole',
        params: { keyword: { type: 'string', required: true, example: 'windows' } },
        run: async (params) => {
            const { keyword } = params;
            try {
                const output = await execToolAsync(`msfconsole -x "search ${keyword}; exit"`, { timeout: 30000 });
                return { status: 'SUCCESS', output, timestamp: new Date().toISOString() };
            } catch (e) {
                return { status: 'ERROR', error: e.message, hint: 'Install Metasploit: https://www.metasploit.com' };
            }
        }
    },

    // WIRELESS
    'airmon_check': {
        name: 'Aircrack-ng - Monitor Mode Check',
        category: 'WIRELESS',
        description: 'Check for wireless interfaces and monitor mode support',
        required: 'airmon-ng',
        params: {},
        run: async (params) => {
            try {
                const output = await execToolAsync(`airmon-ng`, { timeout: 10000 });
                return { status: 'SUCCESS', output, timestamp: new Date().toISOString() };
            } catch (e) {
                return { status: 'ERROR', error: e.message, hint: 'Install Aircrack-ng: apt-get install aircrack-ng' };
            }
        }
    },

    // GENERAL WEB SCANNING
    'nikto_scan': {
        name: 'Nikto - Web Server Scanner',
        category: 'WEB',
        description: 'Web server vulnerability scanner',
        required: 'nikto',
        params: { url: { type: 'string', required: true, example: 'http://target.com' } },
        run: async (params) => {
            const { url } = params;
            try {
                const output = await execToolAsync(`nikto -h ${url}`, { timeout: 60000 });
                return { status: 'SUCCESS', output, timestamp: new Date().toISOString() };
            } catch (e) {
                return { status: 'ERROR', error: e.message, hint: 'Install Nikto: https://github.com/sullo/nikto' };
            }
        }
    },

    'wpscan': {
        name: 'WPScan - WordPress Scanner',
        category: 'WEB',
        description: 'WordPress security scanner',
        required: 'wpscan',
        params: { url: { type: 'string', required: true, example: 'http://target.com' } },
        run: async (params) => {
            const { url } = params;
            try {
                const output = await execToolAsync(`wpscan --url ${url}`, { timeout: 120000 });
                return { status: 'SUCCESS', output, timestamp: new Date().toISOString() };
            } catch (e) {
                return { status: 'ERROR', error: e.message, hint: 'Install WPScan: gem install wpscan' };
            }
        }
    },

    // ADDITIONAL WEB TOOLS
    'zap_scan': {
        name: 'OWASP ZAP - Web App Security Scanner',
        category: 'WEB',
        description: 'Automated OWASP Top 10 vulnerability scanning',
        required: 'zaproxy',
        params: { url: { type: 'string', required: true, example: 'http://target.com' }, policies: { type: 'string', required: false, default: 'default' } },
        run: async (params) => {
            const { url, policies } = params;
            try {
                const output = await execToolAsync(`zap-cli -p 8090 quick-scan --spider --self-contained ${url}`, { timeout: 180000 });
                return { status: 'SUCCESS', output, timestamp: new Date().toISOString() };
            } catch (e) {
                return { status: 'ERROR', error: e.message, hint: 'Install OWASP ZAP: https://www.zaproxy.org' };
            }
        }
    },

    'gobuster': {
        name: 'Gobuster - Directory Enumeration',
        category: 'WEB',
        description: 'Fast directory/file enumeration using brute-force',
        required: 'gobuster',
        params: { url: { type: 'string', required: true, example: 'http://target.com' }, wordlist: { type: 'string', required: false, default: '/usr/share/wordlists/common.txt' } },
        run: async (params) => {
            const { url, wordlist } = params;
            try {
                const output = await execToolAsync(`gobuster dir -u ${url} -w ${wordlist} -q`, { timeout: 120000 });
                return { status: 'SUCCESS', output, timestamp: new Date().toISOString() };
            } catch (e) {
                return { status: 'ERROR', error: e.message, hint: 'Install Gobuster: go install github.com/OJ/gobuster/v3@latest' };
            }
        }
    },

    // ADDITIONAL CREDENTIAL TOOLS
    'hashcat': {
        name: 'Hashcat - Password Hash Cracking',
        category: 'CREDENTIAL',
        description: 'GPU-accelerated password hash cracking',
        required: 'hashcat',
        params: { hashfile: { type: 'string', required: true }, hashtype: { type: 'string', required: true, example: '0' }, wordlist: { type: 'string', required: false } },
        run: async (params) => {
            const { hashfile, hashtype, wordlist } = params;
            try {
                const output = await execToolAsync(`hashcat -m ${hashtype} ${hashfile} ${wordlist || '-a 3 ?l?l?l'}`, { timeout: 300000 });
                return { status: 'SUCCESS', output, timestamp: new Date().toISOString() };
            } catch (e) {
                return { status: 'ERROR', error: e.message, hint: 'Install Hashcat: https://github.com/hashcat/hashcat' };
            }
        }
    },

    'john': {
        name: 'John the Ripper - Hash Cracking',
        category: 'CREDENTIAL',
        description: 'Dictionary and brute-force password hash cracking',
        required: 'john',
        params: { hashfile: { type: 'string', required: true }, wordlist: { type: 'string', required: false, default: '/usr/share/wordlists/rockyou.txt' } },
        run: async (params) => {
            const { hashfile, wordlist } = params;
            try {
                const output = await execToolAsync(`john --wordlist=${wordlist} ${hashfile}`, { timeout: 120000 });
                return { status: 'SUCCESS', output, timestamp: new Date().toISOString() };
            } catch (e) {
                return { status: 'ERROR', error: e.message, hint: 'Install John: apt-get install john' };
            }
        }
    },

    'medusa': {
        name: 'Medusa - Account Takeover Tool',
        category: 'CREDENTIAL',
        description: 'Parallel multi-service credential testing',
        required: 'medusa',
        params: {
            host: { type: 'string', required: true, example: 'target.com' },
            modules: { type: 'string', required: true, example: 'ftp,telnet,ssh' },
            users: { type: 'string', required: false, default: 'admin' },
            passwords: { type: 'string', required: false, default: '/usr/share/wordlists/common.txt' }
        },
        run: async (params) => {
            const { host, modules, users, passwords } = params;
            try {
                const output = await execToolAsync(`medusa -h ${host} -M ${modules} -U ${users} -P ${passwords}`, { timeout: 120000 });
                return { status: 'SUCCESS', output, timestamp: new Date().toISOString() };
            } catch (e) {
                return { status: 'ERROR', error: e.message, hint: 'Install Medusa: apt-get install medusa' };
            }
        }
    },

    // EXPLOIT TOOLS
    'searchsploit': {
        name: 'SearchSploit - Exploit Search',
        category: 'EXPLOIT',
        description: 'Search Exploit-DB for known vulnerabilities',
        required: 'searchsploit',
        params: { query: { type: 'string', required: true, example: 'apache 2.4' } },
        run: async (params) => {
            const { query } = params;
            try {
                const output = await execToolAsync(`searchsploit "${query}"`, { timeout: 30000 });
                return { status: 'SUCCESS', output, timestamp: new Date().toISOString() };
            } catch (e) {
                return { status: 'ERROR', error: e.message, hint: 'Install SearchSploit: apt-get install exploitdb' };
            }
        }
    },

    'commix': {
        name: 'Commix - Command Injection Tester',
        category: 'WEB',
        description: 'Automated command injection detection and exploitation',
        required: 'commix',
        params: { url: { type: 'string', required: true, example: 'http://target.com/ping.php?host=' } },
        run: async (params) => {
            const { url } = params;
            try {
                const output = await execToolAsync(`commix --url="${url}" --batch`, { timeout: 120000 });
                return { status: 'SUCCESS', output, timestamp: new Date().toISOString() };
            } catch (e) {
                return { status: 'ERROR', error: e.message, hint: 'Install Commix: git clone https://github.com/commixproject/commix' };
            }
        }
    },

    // NETWORK ANALYSIS
    'wireshark_cli': {
        name: 'tshark - Network Traffic Analyzer',
        category: 'NETWORK',
        description: 'CLI network packet capture and analysis',
        required: 'tshark',
        params: { interface: { type: 'string', required: true, example: 'eth0' }, filter: { type: 'string', required: false, example: 'tcp.port==80' }, count: { type: 'string', required: false, default: '100' } },
        run: async (params) => {
            const { interface: iface, filter, count } = params;
            try {
                const filterStr = filter ? `-f "${filter}"` : '';
                const output = await execToolAsync(`tshark -i ${iface} -c ${count} ${filterStr}`, { timeout: 60000 });
                return { status: 'SUCCESS', output, timestamp: new Date().toISOString() };
            } catch (e) {
                return { status: 'ERROR', error: e.message, hint: 'Install tshark: apt-get install tshark' };
            }
        }
    },

    'masscan': {
        name: 'Masscan - Internet-Scale Network Scan',
        category: 'NETWORK',
        description: 'Ultra-fast port scanner (TCP only)',
        required: 'masscan',
        params: { target: { type: 'string', required: true, example: '192.168.0.0/16' }, ports: { type: 'string', required: false, default: '1-1000' }, rate: { type: 'string', required: false, default: '5000' } },
        run: async (params) => {
            const { target, ports, rate } = params;
            try {
                const output = await execToolAsync(`masscan ${target} -p ${ports} --rate ${rate}`, { timeout: 120000 });
                return { status: 'SUCCESS', output, timestamp: new Date().toISOString() };
            } catch (e) {
                return { status: 'ERROR', error: e.message, hint: 'Install Masscan: git clone https://github.com/robertdavidgraham/masscan' };
            }
        }
    },

    'theharvester': {
        name: 'TheHarvester - Information Gathering',
        category: 'NETWORK',
        description: 'Email, subdomain, and host harvesting',
        required: 'theHarvester',
        params: { domain: { type: 'string', required: true, example: 'example.com' }, source: { type: 'string', required: false, default: 'all' } },
        run: async (params) => {
            const { domain, source } = params;
            try {
                const output = await execToolAsync(`theHarvester -d ${domain} -b ${source}`, { timeout: 60000 });
                return { status: 'SUCCESS', output, timestamp: new Date().toISOString() };
            } catch (e) {
                return { status: 'ERROR', error: e.message, hint: 'Install theHarvester: pip install theHarvester' };
            }
        }
    },

    // WIRELESS & ADVANCED
    'bettercap': {
        name: 'Bettercap - Man-in-the-Middle Framework',
        category: 'WIRELESS',
        description: 'Advanced MITM, sniffing, and exploitation framework',
        required: 'bettercap',
        params: { interface: { type: 'string', required: true, example: 'eth0' }, target: { type: 'string', required: false, example: '192.168.1.0/24' } },
        run: async (params) => {
            const { interface: iface, target } = params;
            try {
                const targetStr = target ? `-T "${target}"` : '';
                const output = await execToolAsync(`bettercap -iface ${iface} ${targetStr} -eval "caplets/sniffer" -silent`, { timeout: 60000 });
                return { status: 'SUCCESS', output, timestamp: new Date().toISOString() };
            } catch (e) {
                return { status: 'ERROR', error: e.message, hint: 'Install Bettercap: https://www.bettercap.org' };
            }
        }
    },

    'responder': {
        name: 'Responder - LLMNR/NBT-NS Poisoner',
        category: 'NETWORK',
        description: 'Capture NTLM hashes via LLMNR/NBT-NS spoofing',
        required: 'responder',
        params: { interface: { type: 'string', required: true, example: 'eth0' } },
        run: async (params) => {
            const { interface: iface } = params;
            try {
                const output = await execToolAsync(`responder -I ${iface} -A`, { timeout: 60000 });
                return { status: 'SUCCESS', output, timestamp: new Date().toISOString() };
            } catch (e) {
                return { status: 'ERROR', error: e.message, hint: 'Install Responder: git clone https://github.com/lgandx/Responder' };
            }
        }
    },

    'hashcheck': {
        name: 'Hash Type Identifier',
        category: 'CREDENTIAL',
        description: 'Identify hash types for cracking',
        required: 'name-that-hash',
        params: { hash: { type: 'string', required: true, example: '$2y$10$abcdef' } },
        run: async (params) => {
            const { hash } = params;
            try {
                const output = await execToolAsync(`nth "${hash}"`, { timeout: 10000 });
                return { status: 'SUCCESS', output, timestamp: new Date().toISOString() };
            } catch (e) {
                return { status: 'ERROR', error: e.message, hint: 'Install name-that-hash: pip install name-that-hash' };
            }
        }
    }
};

// Execute external tool
async function executeTool(toolId, params) {
    const tool = tools[toolId];
    if (!tool) return { error: 'Tool not found', available: Object.keys(tools) };

    const start = Date.now();
    try {
        const result = await tool.run(params);
        return {
            toolId,
            toolName: tool.name,
            category: tool.category,
            duration: Date.now() - start,
            ...result
        };
    } catch (e) {
        return {
            toolId,
            toolName: tool.name,
            category: tool.category,
            status: 'ERROR',
            error: e.message,
            duration: Date.now() - start
        };
    }
}

// Get tool info without executing
function getToolInfo() {
    return Object.entries(tools).map(([id, t]) => ({
        id,
        name: t.name,
        category: t.category,
        description: t.description,
        required: t.required,
        params: t.params
    }));
}

// Check which tools are available on system
function checkToolAvailability() {
    const available = {};
    const toolsToCheck = [
        'nmap', 'sqlmap', 'hydra', 'msfconsole', 'airmon-ng', 'nikto', 'wpscan',
        'zaproxy', 'gobuster', 'hashcat', 'john', 'medusa', 'searchsploit', 'commix',
        'tshark', 'masscan', 'theHarvester', 'bettercap', 'responder', 'name-that-hash', 'py'
    ];

    // Use 'where' on Windows, 'which' on Linux/Mac
    const checkCmd = process.platform === 'win32' ? 'where' : 'which';

    toolsToCheck.forEach(tool => {
        try {
            execSync(`${checkCmd} ${tool}`, { timeout: 5000, stdio: 'ignore' });
            available[tool] = true;
        } catch (e) {
            // Nmap and SQLmap are "available" if Python is installed because we built fallbacks!
            if ((tool === 'nmap' || tool === 'sqlmap') && available['py']) {
                available[tool] = true;
            } else {
                available[tool] = false;
            }
        }
    });

    return available;
}

module.exports = { tools, executeTool, getToolInfo, checkToolAvailability };
