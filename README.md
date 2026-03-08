<div align="center">

<img src="https://capsule-render.vercel.app/api?type=waving&color=gradient&customColorList=6,11,20&height=180&section=header&text=A.L.I.S.S&fontSize=70&fontColor=ffffff&animation=twinkling&fontAlignY=35&desc=Artificial%20Logic%20Intelligence%20Security%20System&descAlignY=55&descSize=18" width="100%"/>

<h1>
  <img src="https://readme-typing-svg.herokuapp.com?font=Orbitron&size=30&pause=1000&color=00D2FF&center=true&vCenter=true&width=700&lines=Bloomberg+Terminal+for+Cybersecurity;8+Autonomous+AI+Agents;Real-Time+Threat+Detection+%26+Response;Built+for+Hack+N+Win+3.0+%F0%9F%8F%86" alt="Typing SVG" />
</h1>

[![Node.js](https://img.shields.io/badge/Node.js-18+-339933?style=for-the-badge&logo=nodedotjs&logoColor=white)](https://nodejs.org/)
[![React](https://img.shields.io/badge/React-19-61DAFB?style=for-the-badge&logo=react&logoColor=black)](https://reactjs.org/)
[![Vite](https://img.shields.io/badge/Vite-7-646CFF?style=for-the-badge&logo=vite&logoColor=white)](https://vitejs.dev/)
[![Ollama](https://img.shields.io/badge/Ollama-Local_AI-000000?style=for-the-badge&logo=ollama&logoColor=white)](https://ollama.ai/)
[![SQLite](https://img.shields.io/badge/SQLite-003B57?style=for-the-badge&logo=sqlite&logoColor=white)](https://www.sqlite.org/)
[![WebSocket](https://img.shields.io/badge/WebSocket-Real_Time-010101?style=for-the-badge&logo=socketdotio&logoColor=white)](https://developer.mozilla.org/en-US/docs/Web/API/WebSockets_API)
[![License](https://img.shields.io/badge/License-MIT-00ff9d?style=for-the-badge)](LICENSE)

<br/>

**An enterprise-grade, AI-powered Security Operations Center (SOC) dashboard that monitors, detects, investigates, and responds to cyber & physical threats — all in real-time, entirely locally, with zero cloud dependency.**

<br/>

[🚀 Quick Start](#-quick-start) · [📸 Screenshots](#-screenshots) · [🏗️ Architecture](#%EF%B8%8F-system-architecture) · [🤖 Agents](#-the-8-agent-autonomous-hive) · [🛠️ Tech Stack](#%EF%B8%8F-technical-stack) · [📊 Stats](#-project-stats)

</div>

---

## 🏆 Built for Hack N Win 3.0

> *"Like Bloomberg Terminal, but for Cybersecurity"* — Dense, real-time, data-driven decision making for security operations centers.

ALISS is not just a dashboard — it's a **complete autonomous security ecosystem** with 8 AI agents, a local RAG intelligence engine, 29+ integrated pentesting tools, and a physical-cyber bridge that can lock down buildings when threats are detected.

---

## ✨ Features at a Glance

<table>
<tr>
<td width="33%" align="center">

### 🦅 8 AI Agents
Autonomous multi-agent hive system — detect, investigate, defend, and report without human intervention

</td>
<td width="33%" align="center">

### 📡 Real-Time Monitoring
5-second scan cycles with live WebSocket broadcasting. Sub-200ms detection-to-display latency

</td>
<td width="33%" align="center">

### 🧠 Local LLM Engine
100% offline AI with Ollama (Mistral 7B + LLaVA). Zero API costs, zero data leakage

</td>
</tr>
<tr>
<td width="33%" align="center">

### 📚 RAG Intelligence
1,500+ CVEs, 600 MITRE ATT&CK techniques, 52 APT profiles — all queried in real-time

</td>
<td width="33%" align="center">

### ⚔️ 29+ Pentest Tools
Nmap, SQLMap, Hydra, Nikto, Gobuster, Aircrack-ng, and more — all integrated into one UI

</td>
<td width="33%" align="center">

### 👁️ Physical Security
VLM camera feed with zone-based lockdown. Bridges cyber threats with physical access control

</td>
</tr>
<tr>
<td width="33%" align="center">

### 🔥 WipeX Engine
Military-grade data destruction with NIST, DoD, Gutmann standards and compliance certificates

</td>
<td width="33%" align="center">

### 📋 Auto-Reporting
AI-generated incident reports with full attack timelines, IOCs, and remediation steps

</td>
<td width="33%" align="center">

### 🎨 Cyberpunk UI
Bloomberg-style dense layout with dark theme, neon accents, and 22 React components

</td>
</tr>
</table>

---

## 📸 Screenshots

<div align="center">

### 🖥️ Main SOC Dashboard
![Main Dashboard](Assets/main_dashboard.png)
*Full Bloomberg-style terminal with live network, process, log scanning, AI chat, threat intelligence, physical security cameras, and 8-agent status roster — all updating in real-time via WebSocket*

---

### 🌐 H.A.W.K Network Deep Analysis
![Network Scanner](Assets/network_scanner.jpeg)
*Foreign IP analysis, top processes by connections, open listening ports, full connection table (netstat -ano), and AI-powered network threat assessment*

---

### 🗺️ Network Topology Map
![Network Topology](Assets/network_topology.jpeg)
*Interactive network topology visualization showing local node, external endpoints, high-traffic connections, and real-time AI analysis with threat level scoring*

---

### ⚙️ Process Scanner & Anomaly Detection
![Process Scanner](Assets/process_scanner.jpeg)
*Top memory consumers, high-thread processes, suspicious process detection — all with PID, PPID, memory, and thread count details*

---

### ⚔️ Pentesting Toolkit
![Pentest Toolkit](Assets/pentest_toolkit.jpeg)
*29+ integrated security tools across 5 categories: Network (7), Web (7), Credential (6), Exploit (2), Wireless (2) — with parameter input and real-time execution*

---

### 🔥 WipeX Data Destruction Engine
![WipeX Engine](Assets/wipex_engine.jpeg)
*Military-grade data destruction with NIST SP 800-88, DoD 5220.22-M, Gutmann 35-Pass, and ATA Secure Erase — with compliance framework certificates (NIST, HIPAA, PCI DSS, GDPR, SOX)*

</div>

---

## 🏗️ System Architecture

### High-Level Overview

```mermaid
flowchart TB
    subgraph CLIENT["🖥️ Frontend — React + Vite :5173"]
        direction TB
        A[22 React Components] --> B[useWebSocket Hook]
        A --> C[Recharts Visualization]
        A --> D[Cyberpunk CSS Theme]
    end

    subgraph SERVER["⚙️ Backend — Express + WS :3001"]
        direction TB
        E[REST API Endpoints] --> F[Agent Orchestrator]
        G[WebSocket Server] --> F
        F --> H[Scanner Engine]
        F --> I[RAG Engine]
        F --> J[Pentest Engine]
        F --> K[WipeX Engine]
        H --> L[SQLite Database]
    end

    subgraph AI["🧠 Local AI — Ollama :11434"]
        direction TB
        M[aliss-core — Mistral 7B]
        N[aliss-core — Fast 128t]
        O[llava — 7B Vision]
    end

    CLIENT <-->|"WebSocket + REST"| SERVER
    SERVER <-->|"LLM Queries"| AI

    style CLIENT fill:#0d1117,stroke:#00d2ff,stroke-width:2px,color:#fff
    style SERVER fill:#0d1117,stroke:#ff3838,stroke-width:2px,color:#fff
    style AI fill:#0d1117,stroke:#00ff9d,stroke-width:2px,color:#fff
```

### Agent Pipeline Flow

```mermaid
flowchart LR
    subgraph SCAN["📡 Scan Cycle (Every 5s)"]
        S1[Network Scanner] --> S4[Data Bus]
        S2[Process Scanner] --> S4
        S3[Log Scanner] --> S4
    end

    S4 --> HAWK

    subgraph AGENTS["🤖 Agent Chain Reaction"]
        HAWK["🦅 H.A.W.K\nThreat Detection"]
        IRIS["🔬 I.R.I.S\nForensic Analysis"]
        AEGIS["🛡️ AEGIS\nDefensive Response"]
        SCRIBE["📋 SCRIBE\nIncident Reporting"]
        AEGISX["👁️ AEGIS-X\nPhysical Security"]

        HAWK -->|"risk > 7\nTHREAT_DETECTED"| IRIS
        IRIS -->|"INVESTIGATION_COMPLETE"| AEGIS
        AEGIS -->|"ACTIONS_RECOMMENDED"| SCRIBE
        HAWK -->|"parallel"| AEGISX
    end

    subgraph OUTPUT["📊 Dashboard Output"]
        O1[Live Alerts Feed]
        O2[Investigation Panel]
        O3[Action Recommendations]
        O4[Incident Report PDF]
        O5[Physical Lockdown Status]
    end

    SCRIBE --> O4
    AEGIS --> O3
    IRIS --> O2
    HAWK --> O1
    AEGISX --> O5

    style HAWK fill:#ff3838,stroke:#c0392b,color:#fff
    style IRIS fill:#448aff,stroke:#1976d2,color:#fff
    style AEGIS fill:#00ff9d,stroke:#00cc7d,color:#000
    style SCRIBE fill:#ffab00,stroke:#ff8f00,color:#000
    style AEGISX fill:#ff007a,stroke:#c0005a,color:#fff
```

### Multi-Model AI Routing

```mermaid
flowchart TD
    REQ[Incoming Request] --> ROUTER{AI Router}

    ROUTER -->|"Chat / Forensics\nDeep Analysis"| MODEL1["🧠 aliss-core\nMistral 7B\n⏱️ 20s timeout\n📝 512 tokens"]
    ROUTER -->|"Background Agents\nHAWK / Scanning"| MODEL2["⚡ aliss-core\nFast Mode\n⏱️ 6s timeout\n📝 128 tokens"]
    ROUTER -->|"Camera Feed\nPhysical Security"| MODEL3["👁️ llava\n7B Vision\n⏱️ 10s timeout\n📝 256 tokens"]

    MODEL1 --> RAG["📚 RAG Context Injection\n1500+ CVEs | 600 MITRE | 52 APTs"]
    MODEL2 --> RAG
    RAG --> RESP[AI Response]

    style MODEL1 fill:#448aff,stroke:#1976d2,color:#fff
    style MODEL2 fill:#ff3838,stroke:#c0392b,color:#fff
    style MODEL3 fill:#ff007a,stroke:#c0005a,color:#fff
    style RAG fill:#00ff9d,stroke:#00cc7d,color:#000
```

### Threat Detection Timeline

```mermaid
sequenceDiagram
    participant SC as 📡 Scanner
    participant HK as 🦅 HAWK
    participant IR as 🔬 IRIS
    participant AE as 🛡️ AEGIS
    participant AX as 👁️ AEGIS-X
    participant SR as 📋 SCRIBE
    participant DB as 🖥️ Dashboard

    SC->>HK: T+0s — Scan data (network, process, logs)
    HK->>HK: AI Analysis — Risk Score 8.5
    HK->>DB: T+0.2s — THREAT_DETECTED alert
    HK->>IR: T+0.2s — Trigger investigation
    HK->>AX: T+0.2s — Trigger physical check
    IR->>IR: Reconstruct attack timeline
    IR->>DB: T+0.5s — Investigation results
    IR->>AE: T+0.5s — INVESTIGATION_COMPLETE
    AX->>AX: VLM camera analysis
    AX->>DB: T+0.5s — Zone lockdown if needed
    AE->>AE: Generate containment actions
    AE->>DB: T+0.7s — Action recommendations
    AE->>SR: T+0.7s — ACTIONS_RECOMMENDED
    SR->>SR: Generate formal incident report
    SR->>DB: T+0.9s — Report download link

    Note over SC,DB: ⚡ Full pipeline: < 6 seconds from detection to report
```

---

## 🤖 The 8-Agent Autonomous Hive

<table>
<tr>
<th>Agent</th>
<th>Codename</th>
<th>Role</th>
<th>Trigger</th>
<th>Output</th>
</tr>
<tr>
<td>🦅</td>
<td><b>H.A.W.K</b></td>
<td>Threat Detection & Hunting</td>
<td>Every 10s scan cycle</td>
<td>Risk score (0-10), threat classification</td>
</tr>
<tr>
<td>🔬</td>
<td><b>I.R.I.S</b></td>
<td>Forensic Investigation</td>
<td><code>THREAT_DETECTED</code> (risk > 7)</td>
<td>Attack timeline, entry vector, attacker profile</td>
</tr>
<tr>
<td>🛡️</td>
<td><b>AEGIS</b></td>
<td>Defensive Response</td>
<td><code>INVESTIGATION_COMPLETE</code></td>
<td>Kill process, block IP, isolate, escalate</td>
</tr>
<tr>
<td>📋</td>
<td><b>SCRIBE</b></td>
<td>Incident Reporting</td>
<td><code>ACTIONS_RECOMMENDED</code></td>
<td>Formal HTML incident report with IOCs</td>
</tr>
<tr>
<td>👁️</td>
<td><b>AEGIS-X</b></td>
<td>Physical-Cyber Bridge</td>
<td>Parallel with HAWK (every 5s)</td>
<td>Zone lockdown, gate control, VLM detection</td>
</tr>
<tr>
<td>🎯</td>
<td><b>VULANNER</b></td>
<td>Vulnerability Assessment</td>
<td>On-demand scanning</td>
<td>CVE matching, vulnerability report</td>
</tr>
<tr>
<td>📋</td>
<td><b>COMPLIANT</b></td>
<td>Compliance Auditing</td>
<td>Manual trigger</td>
<td>PCI-DSS, HIPAA, SOC2, ISO 27001 audit</td>
</tr>
<tr>
<td>⚔️</td>
<td><b>TOOLMASTER</b></td>
<td>Security Tool Orchestrator</td>
<td>Tool execution requests</td>
<td>Manages 29+ integrated security tools</td>
</tr>
</table>

---

## 🛠️ Technical Stack

### Core Technologies

| Layer | Technology | Version | Purpose |
|-------|-----------|---------|---------|
| **Frontend** | React | 19.2 | Component-based SOC dashboard |
| **Bundler** | Vite | 7.3 | Lightning-fast HMR dev server |
| **Charts** | Recharts | 3.8 | Real-time system metric visualization |
| **Styling** | Vanilla CSS | — | Cyberpunk dark theme with CSS variables |
| **Backend** | Express.js | 4.18 | REST API + route handling |
| **Real-Time** | ws (WebSocket) | 8.16 | Bidirectional live data streaming |
| **Database** | better-sqlite3 | 11.0 | Persistent event/alert/incident storage |
| **AI Engine** | Ollama | Latest | Local LLM inference (Mistral + LLaVA) |
| **HTTP** | node-fetch | 2.7 | Ollama API communication |
| **PDF** | Puppeteer | 22.0 | WipeX certificate generation |
| **Utils** | uuid, dotenv, cors | Latest | Config, CORS, unique IDs |

### AI Models

| Model | Base | Parameters | Use Case | Timeout | Max Tokens |
|-------|------|-----------|----------|---------|------------|
| `aliss-core` (Deep) | Mistral 7B | 7B | Chat, Forensics, Deep Analysis | 20s | 512 |
| `aliss-core` (Fast) | Mistral 7B | 7B | HAWK scanning, Background agents | 6s | 128 |
| `llava` | LLaVA | 7B | Camera feed, Physical security VLM | 10s | 256 |

### RAG Knowledge Base Stats

| Dataset | Count | Source |
|---------|-------|--------|
| CVE Vulnerabilities | 1,502 | NIST NVD (Critical + Mass-exploited) |
| MITRE ATT&CK Techniques | 600 | MITRE Framework |
| APT Threat Actor Profiles | 52 | Nation-state TTPs |
| Port & Process Intelligence | 100+ | Risk metadata scoring |

### Integrated Security Tools (29+)

| Category | Count | Tools |
|----------|-------|-------|
| 🌐 Network | 7 | Nmap, Masscan, Netcat, Hping3, Traceroute, ARP-scan, TCPdump |
| 🕸️ Web | 7 | SQLMap, Nikto, Gobuster, Dirb, WPScan, SSLScan, Whatweb |
| 🔑 Credential | 6 | Hydra, John, Hashcat, Medusa, CeWL, Mimikatz |
| 💥 Exploit | 2 | Metasploit, SearchSploit |
| 📡 Wireless | 2 | Aircrack-ng, Bettercap |
| 🐍 Python Fallbacks | 2 | tiny_nmap.py, tiny_sqlmap.py |

---

## 📊 Project Stats

<table>
<tr>
<td align="center"><b>📁 Total Files</b><br/><code>55+</code></td>
<td align="center"><b>🧩 React Components</b><br/><code>22</code></td>
<td align="center"><b>🤖 AI Agents</b><br/><code>8</code></td>
<td align="center"><b>🔧 Security Tools</b><br/><code>29+</code></td>
</tr>
<tr>
<td align="center"><b>📡 WebSocket Events</b><br/><code>20+</code></td>
<td align="center"><b>📚 RAG Entries</b><br/><code>2,154</code></td>
<td align="center"><b>🧠 AI Models</b><br/><code>3</code></td>
<td align="center"><b>⚡ Scan Interval</b><br/><code>5s</code></td>
</tr>
</table>

### Performance Benchmarks

| Metric | Value |
|--------|-------|
| Scan cycle duration | < 3 seconds |
| Detection to display latency | < 200ms |
| AI response (local Ollama) | 2–5 seconds |
| Full threat pipeline (detect → report) | < 6 seconds |
| WebSocket broadcast time | < 200ms |
| Dashboard page load | < 2 seconds |
| Concurrent WebSocket clients | 50+ |

### WebSocket Message Types (20+)

| Category | Events |
|----------|--------|
| **Initialization** | `init` |
| **Scanning** | `scan_network`, `scan_processes`, `scan_logs`, `metrics` |
| **Threats** | `threat_detected`, `cti_correlations` |
| **Investigation** | `investigation`, `actions`, `incident_report` |
| **Physical** | `physical_status`, `physical_lockdown`, `aegisx_status` |
| **Agents** | `agent_status`, `agent_statuses` |
| **Alerts** | `alerts`, `events`, `cti_feed` |

### Database Schema

```mermaid
erDiagram
    EVENTS {
        int event_id PK
        text agent
        text event_type
        text severity
        text message
        datetime timestamp
        json details
    }
    ALERTS {
        int alert_id PK
        text severity
        text message
        datetime timestamp
    }
    AGENT_STATUS {
        text agent_name PK
        text status
        text last_action
        datetime timestamp
    }
    INCIDENTS {
        int incident_id PK
        datetime timestamp
        json investigation
        json actions
        text report_url
    }

    EVENTS ||--o{ ALERTS : "triggers"
    EVENTS ||--o{ INCIDENTS : "escalates to"
    AGENT_STATUS ||--o{ EVENTS : "generates"
```

---

## 🗂️ Project Structure

```
ALISS/
├── 📁 backend/                        # Express + WebSocket Server
│   ├── index.js                       # Main server entry (REST + WS + scan loops)
│   ├── ai.js                          # Multi-model Ollama routing engine
│   ├── rag.js                         # RAG intelligence query engine
│   ├── rag-data.json                  # 1500+ CVEs, 600 MITRE, 52 APTs
│   ├── scanner.js                     # Network/Process/Log scanners (netstat, wmic)
│   ├── db.js                          # SQLite database (events, alerts, incidents)
│   ├── pentest.js                     # 29+ integrated pentesting tools
│   ├── externalTools.js               # External tool integration + Python fallbacks
│   ├── realTimeAnalyzer.js            # Deep network & process analysis
│   ├── wipex.js                       # WipeX data destruction engine
│   ├── aiLogger.js                    # AI decision audit trail
│   ├── build-rag.js                   # RAG knowledge base builder
│   ├── Modelfile                      # Custom Ollama model persona
│   ├── 📁 agents/                     # 8 Autonomous AI Agent Scripts
│   │   ├── hawk.js                    # 🦅 H.A.W.K — Threat detection
│   │   ├── iris.js                    # 🔬 I.R.I.S — Forensic investigation
│   │   ├── aegis.js                   # 🛡️ AEGIS — Defensive actions
│   │   ├── scribe.js                  # 📋 SCRIBE — Incident reporting
│   │   ├── aegisx.js                  # 👁️ AEGIS-X — Physical-cyber bridge
│   │   ├── vulanner.js                # 🎯 VULANNER — Vulnerability scanner
│   │   ├── compliant.js               # 📋 COMPLIANT — Compliance auditor
│   │   └── toolmaster.js              # ⚔️ TOOLMASTER — Tool orchestrator
│   └── 📁 python_tools/              # Native Python fallback scripts
│       ├── tiny_nmap.py               # Port scanner (nmap replacement)
│       └── tiny_sqlmap.py             # SQLi scanner (sqlmap replacement)
│
├── 📁 dashboard/                      # React + Vite Frontend
│   ├── index.html                     # Entry HTML
│   ├── vite.config.js                 # Vite configuration
│   └── 📁 src/
│       ├── App.jsx                    # Main grid layout
│       ├── main.jsx                   # React entry point
│       ├── index.css                  # Cyberpunk design system
│       ├── ai-network.css             # AI analysis styling
│       ├── 📁 hooks/
│       │   └── useWebSocket.js        # Real-time state management
│       └── 📁 components/             # 22 React Components
│           ├── Header.jsx             # Top nav — search, stats, tools
│           ├── StatsBar.jsx           # Quick metrics bar
│           ├── NetworkScanner.jsx     # Network connections table
│           ├── ProcessScanner.jsx     # Running processes table
│           ├── LogScanner.jsx         # Windows event logs
│           ├── AlertsFeed.jsx         # Real-time alerts feed
│           ├── ChatTerminal.jsx       # AI chat interface
│           ├── AegisEye.jsx           # VLM camera + physical zones
│           ├── ThreatIntel.jsx        # CTI database viewer
│           ├── SystemMetrics.jsx      # CPU/Memory/Disk charts
│           ├── AgentRoster.jsx        # 8-agent status bar
│           ├── KillerX.jsx            # Investigation + action panel
│           ├── PentestDashboard.jsx   # Pentest tool launcher
│           ├── PentestToolbox.jsx     # Tool configuration UI
│           ├── WipeXModal.jsx         # Data destruction interface
│           ├── NetworkTopologyMap.jsx  # Network graph visualization
│           ├── DeepNetworkAnalysis.jsx # Deep network drill-down
│           ├── DeepProcessAnalysis.jsx # Deep process drill-down
│           ├── AINetworkAnalysis.jsx   # AI-powered network insights
│           ├── EventsMonitor.jsx      # Event timeline monitor
│           ├── ExpandablePanel.jsx    # Reusable expandable panels
│           └── ToolExecutionLog.jsx   # Tool output console
│
├── 📁 Assets/                         # Screenshots & media
├── .gitignore                         # Git ignore rules
└── README.md                          # This file
```

---

## 🚀 Quick Start

### Prerequisites

| Requirement | Minimum |
|------------|---------|
| Node.js | v18+ |
| Ollama | Latest |
| RAM | 8 GB (for LLM models) |
| OS | Windows 10+ / Ubuntu 22.04+ |

### Installation

```bash
# 1. Clone the repository
git clone https://github.com/abhishekk-y/ALISS.git
cd ALISS

# 2. Pull AI models
ollama pull mistral
ollama pull llava

# 3. Create custom ALISS-CORE model
cd backend
ollama create aliss-core -f Modelfile

# 4. Install backend dependencies
npm install

# 5. Install dashboard dependencies
cd ../dashboard
npm install
```

### Launch

```bash
# Terminal 1 — Backend Server
cd backend
node index.js                    # Runs on http://localhost:3001

# Terminal 2 — Dashboard
cd dashboard
npm run dev                      # Runs on http://localhost:5173
```

### Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `OLLAMA_URL` | `http://localhost:11434` | Ollama API endpoint |
| `OLLAMA_MODEL` | `aliss-core` | Primary LLM model |
| `PORT` | `3001` | Backend server port |

---

## 🎮 Live Attack Demo

For live demonstrations, deploy ALISS on a VirtualBox VM and attack it from your host:

```bash
# Port Scan
nmap -sV <VM_IP>

# Aggressive Scan
nmap -A -T4 <VM_IP>

# Brute Force SSH
hydra -l root -P /usr/share/wordlists/rockyou.txt ssh://<VM_IP>

# SQL Injection
sqlmap -u "http://<VM_IP>:3001/api/scan?id=1" --batch
```

> **Watch ALISS detect, investigate, and respond in real-time — HAWK hunts, IRIS investigates, AEGIS defends, AEGIS-X locks gates, and SCRIBE generates the report. All within 6 seconds.**

---

## 👥 Team

<div align="center">

| [Abhishek Yadav](https://github.com/abhishekk-y) | [Anurag Singh](https://github.com/anurag9140chauhan) | [Ishan Munday](https://github.com/Sharingan001) | [Shubhanshu Yadav](https://github.com/Shubhanshu-ydv) |
|:---:|:---:|:---:|:---:|
| 🔧 Core Developer | 🎓 Team Leader | 🔧 Core Developer | 🧪 Testing & QA |

</div>

---

## 📜 License

MIT License © 2026 — ALISS Team

---

<div align="center">

### ⭐ Star this repo if you find it helpful!

<br/>

<img src="https://capsule-render.vercel.app/api?type=waving&color=gradient&customColorList=6,11,20&height=100&section=footer" width="100%"/>

**Built with 💙 for Hack N Win 3.0**

</div>
