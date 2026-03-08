import { useState, useEffect, useMemo, useRef } from 'react';

const API = 'http://localhost:3001';

export default function AINetworkAnalysis({ data }) {
  const [aiReport, setAiReport] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);
  const [lastAnalyzed, setLastAnalyzed] = useState(null);
  const [autoRefresh, setAutoRefresh] = useState(false);
  const timerRef = useRef(null);
  const devices = data?.devices || [];

  // Real-time stats computed from live netstat data
  const stats = useMemo(() => {
    const established = devices.filter(d => d.state === 'ESTABLISHED');
    const listening = devices.filter(d => d.state === 'LISTENING');
    const foreignIPs = [...new Set(established.map(d => d.ip || d.foreign?.split(':')[0]).filter(ip => ip && ip !== '0.0.0.0' && ip !== '*'))];
    const riskyPorts = [4444, 1234, 5555, 6666, 31337, 12345, 65535, 8888, 9999];
    const risky = devices.filter(d => { const p = parseInt(d.foreign?.split(':').pop()); return riskyPorts.includes(p); });
    const synSent = devices.filter(d => d.state === 'SYN_SENT');
    const closeWait = devices.filter(d => d.state === 'CLOSE_WAIT');

    const flags = [];
    if (risky.length > 0) flags.push({ sev: 'CRITICAL', msg: `${risky.length} connections on known-malicious ports` });
    if (synSent.length > 3) flags.push({ sev: 'HIGH', msg: `${synSent.length} SYN_SENT — possible port scan` });
    if (closeWait.length > 5) flags.push({ sev: 'MEDIUM', msg: `${closeWait.length} CLOSE_WAIT — resource leak` });

    const knownPorts = { 80: 'HTTP', 443: 'HTTPS', 22: 'SSH', 3389: 'RDP', 445: 'SMB', 53: 'DNS', 11434: 'OLLAMA', 3001: 'ALISS', 5173: 'VITE' };
    const services = [];
    for (const d of listening) { const p = parseInt(d.local?.split(':').pop()); if (knownPorts[p]) services.push({ port: p, name: knownPorts[p] }); }

    let risk = 'LOW';
    if (risky.length > 0) risk = 'CRITICAL';
    else if (synSent.length > 3 || foreignIPs.length > 20) risk = 'HIGH';
    else if (established.length > 50) risk = 'MEDIUM';

    return { established: established.length, listening: listening.length, foreignIPs, risky, flags, services, risk };
  }, [devices]);

  // Call the real AI to analyze network data
  async function runAIAnalysis() {
    if (devices.length === 0) return;
    setLoading(true);
    setError(null);
    try {
      const summary = `Analyze these LIVE network connections:
TOTAL: ${devices.length} | ESTABLISHED: ${stats.established} | LISTENING: ${stats.listening}
UNIQUE FOREIGN IPs: ${stats.foreignIPs.length}

TOP FOREIGN IPs:
${stats.foreignIPs.slice(0, 12).map(ip => {
        const conns = devices.filter(d => (d.ip || d.foreign?.split(':')[0]) === ip);
        const ports = [...new Set(conns.map(d => d.foreign?.split(':').pop()))].join(',');
        return `  ${ip} — ${conns.length} conns (ports: ${ports})`;
      }).join('\n')}

LISTENING PORTS:
${stats.services.map(s => `  :${s.port} (${s.name})`).join('\n')}

SAMPLE ESTABLISHED:
${devices.filter(d => d.state === 'ESTABLISHED').slice(0, 15).map(d => `  ${d.proto} ${d.local} → ${d.foreign} PID:${d.pid}`).join('\n')}

Provide: threat assessment, suspicious patterns, C2 indicators, risk score 1-10, MITRE mappings, recommendations.`;

      const res = await fetch(`${API}/api/chat`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ message: summary })
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const json = await res.json();
      setAiReport(json.response || 'No analysis available');
      setLastAnalyzed(new Date());
    } catch (e) {
      setError(e.message);
    } finally {
      setLoading(false);
    }
  }

  // Auto-refresh
  useEffect(() => {
    if (autoRefresh) { timerRef.current = setInterval(runAIAnalysis, 60000); }
    return () => { if (timerRef.current) clearInterval(timerRef.current); };
  }, [autoRefresh, devices.length]);

  // Auto-analyze on first mount
  useEffect(() => {
    if (devices.length > 0 && !aiReport && !loading) runAIAnalysis();
  }, [devices.length]);

  const sevColor = { CRITICAL: '#f43f5e', HIGH: '#f59e0b', MEDIUM: '#eab308', LOW: '#10b981' };

  // Render AI markdown-ish output with styling
  function renderReport(text) {
    if (!text) return null;
    return text.split('\n').map((line, i) => {
      const t = line.trim();
      if (!t) return <div key={i} style={{ height: '5px' }} />;
      if (t.startsWith('##')) return <div key={i} style={{ color: '#3b82f6', fontWeight: 700, fontSize: '9px', letterSpacing: '1px', marginTop: '8px', marginBottom: '3px', borderBottom: '1px solid rgba(59,130,246,0.2)', paddingBottom: '2px' }}>{t.replace(/^#+\s*/, '')}</div>;
      if (t.match(/\[CRITICAL\]|CRITICAL/)) return <div key={i} style={{ color: '#f43f5e', fontSize: '8px', padding: '2px 4px', background: 'rgba(244,63,94,0.1)', borderLeft: '2px solid #f43f5e', marginBottom: '2px' }}>{t}</div>;
      if (t.match(/\[HIGH\]|HIGH/)) return <div key={i} style={{ color: '#f59e0b', fontSize: '8px', padding: '2px 4px', background: 'rgba(245,158,11,0.08)', borderLeft: '2px solid #f59e0b', marginBottom: '2px' }}>{t}</div>;
      if (t.match(/T\d{4}/)) return <div key={i} style={{ color: '#8b5cf6', fontSize: '8px', padding: '2px 4px', background: 'rgba(139,92,246,0.06)', borderLeft: '2px solid #8b5cf6', marginBottom: '2px' }}>{t}</div>;
      if (t.startsWith('-') || t.startsWith('•') || t.startsWith('*')) return <div key={i} style={{ color: 'var(--text)', fontSize: '8px', paddingLeft: '6px', marginBottom: '1px' }}>{t}</div>;
      if (t.startsWith('**')) return <div key={i} style={{ color: '#e2e8f0', fontSize: '8px', fontWeight: 600, marginTop: '3px' }}>{t.replace(/\*\*/g, '')}</div>;
      return <div key={i} style={{ color: 'var(--neutral)', fontSize: '8px', lineHeight: '1.4' }}>{t}</div>;
    });
  }

  return (
    <div style={{ padding: '10px', height: '100%', display: 'flex', flexDirection: 'column', fontFamily: "'IBM Plex Mono', monospace" }}>
      {/* Header */}
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '8px', paddingBottom: '6px', borderBottom: '1px solid var(--border)' }}>
        <div>
          <div style={{ fontSize: '9px', fontWeight: 700, color: '#3b82f6', letterSpacing: '2px' }}>AI NETWORK ANALYSIS</div>
          <div style={{ fontSize: '6px', color: 'var(--dim)', marginTop: '1px' }}>ALISS-CORE + MITRE ATT&CK RAG</div>
        </div>
        <div style={{ display: 'flex', gap: '3px' }}>
          <button onClick={() => setAutoRefresh(!autoRefresh)} style={{
            background: autoRefresh ? 'rgba(16,185,129,0.2)' : 'transparent',
            border: `1px solid ${autoRefresh ? '#10b981' : 'var(--border)'}`,
            color: autoRefresh ? '#10b981' : 'var(--dim)',
            padding: '2px 5px', fontSize: '6px', cursor: 'pointer', borderRadius: '2px', fontFamily: 'inherit'
          }}>{autoRefresh ? 'AUTO' : 'MANUAL'}</button>
          <button onClick={runAIAnalysis} disabled={loading} style={{
            background: loading ? 'rgba(59,130,246,0.1)' : 'rgba(59,130,246,0.2)',
            border: '1px solid #3b82f6', color: '#3b82f6',
            padding: '2px 6px', fontSize: '6px', cursor: loading ? 'wait' : 'pointer', borderRadius: '2px', fontFamily: 'inherit'
          }}>{loading ? '...' : 'ANALYZE'}</button>
        </div>
      </div>

      {/* Risk Level */}
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '6px 8px', marginBottom: '6px', background: `${sevColor[stats.risk]}10`, border: `1px solid ${sevColor[stats.risk]}30`, borderRadius: '3px' }}>
        <span style={{ fontSize: '7px', color: 'var(--dim)', letterSpacing: '1px' }}>THREAT LEVEL</span>
        <span style={{ fontSize: '11px', fontWeight: 700, color: sevColor[stats.risk] }}>{stats.risk}</span>
      </div>

      {/* Quick Stats */}
      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1fr', gap: '3px', marginBottom: '6px' }}>
        {[
          { label: 'CONNS', val: devices.length, col: '#3b82f6' },
          { label: 'ESTAB', val: stats.established, col: '#10b981' },
          { label: 'LISTEN', val: stats.listening, col: '#8b5cf6' },
        ].map((s, i) => (
          <div key={i} style={{ background: 'var(--bg-deep)', padding: '4px', borderRadius: '2px', border: '1px solid var(--border)', textAlign: 'center' }}>
            <div style={{ fontSize: '12px', fontWeight: 700, color: s.col }}>{s.val}</div>
            <div style={{ fontSize: '6px', color: 'var(--dim)', letterSpacing: '1px' }}>{s.label}</div>
          </div>
        ))}
      </div>

      {/* Unique IPs + Services */}
      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '3px', marginBottom: '6px' }}>
        <div style={{ background: 'var(--bg-deep)', padding: '4px', borderRadius: '2px', border: '1px solid var(--border)', textAlign: 'center' }}>
          <div style={{ fontSize: '12px', fontWeight: 700, color: '#10b981' }}>{stats.foreignIPs.length}</div>
          <div style={{ fontSize: '6px', color: 'var(--dim)', letterSpacing: '1px' }}>UNIQUE IPs</div>
        </div>
        <div style={{ background: 'var(--bg-deep)', padding: '4px', borderRadius: '2px', border: '1px solid var(--border)', textAlign: 'center' }}>
          <div style={{ fontSize: '12px', fontWeight: 700, color: '#8b5cf6' }}>{stats.services.length}</div>
          <div style={{ fontSize: '6px', color: 'var(--dim)', letterSpacing: '1px' }}>SERVICES</div>
        </div>
      </div>

      {/* Instant Flags */}
      {stats.flags.length > 0 && (
        <div style={{ marginBottom: '6px' }}>
          <div style={{ fontSize: '7px', color: 'var(--dim)', letterSpacing: '1px', marginBottom: '3px', fontWeight: 600 }}>ALERTS</div>
          {stats.flags.map((f, i) => (
            <div key={i} style={{ fontSize: '7px', padding: '2px 5px', marginBottom: '2px', background: `${sevColor[f.sev]}10`, borderLeft: `2px solid ${sevColor[f.sev]}`, color: sevColor[f.sev], borderRadius: '0 2px 2px 0' }}>
              [{f.sev}] {f.msg}
            </div>
          ))}
        </div>
      )}

      {/* Services */}
      {stats.services.length > 0 && (
        <div style={{ marginBottom: '6px' }}>
          <div style={{ fontSize: '7px', color: 'var(--dim)', letterSpacing: '1px', marginBottom: '3px', fontWeight: 600 }}>SERVICES</div>
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: '2px' }}>
            {stats.services.map((s, i) => (
              <span key={i} style={{ fontSize: '6px', padding: '1px 4px', background: 'rgba(139,92,246,0.1)', border: '1px solid rgba(139,92,246,0.3)', borderRadius: '2px', color: '#8b5cf6' }}>
                :{s.port} {s.name}
              </span>
            ))}
          </div>
        </div>
      )}

      {/* AI Report */}
      <div style={{ flex: 1, overflow: 'auto', borderTop: '1px solid var(--border)', paddingTop: '6px' }}>
        <div style={{ fontSize: '7px', color: 'var(--dim)', letterSpacing: '1px', marginBottom: '3px', fontWeight: 600 }}>
          AI ANALYSIS {lastAnalyzed && <span style={{ fontWeight: 400 }}>({lastAnalyzed.toLocaleTimeString()})</span>}
        </div>

        {loading && (
          <div style={{ textAlign: 'center', padding: '16px', color: '#3b82f6' }}>
            <div style={{ fontSize: '14px', marginBottom: '6px' }}>...</div>
            <div style={{ fontSize: '8px', letterSpacing: '2px' }}>ANALYZING...</div>
            <div style={{ fontSize: '6px', color: 'var(--dim)', marginTop: '3px' }}>aliss-core + RAG context</div>
          </div>
        )}

        {error && (
          <div style={{ padding: '6px', background: 'rgba(244,63,94,0.1)', border: '1px solid rgba(244,63,94,0.3)', borderRadius: '2px', color: '#f43f5e', fontSize: '8px' }}>
            ERROR: {error}
          </div>
        )}

        {!loading && !error && aiReport && renderReport(aiReport)}

        {!loading && !error && !aiReport && (
          <div style={{ textAlign: 'center', padding: '16px', color: 'var(--dim)' }}>
            <div style={{ fontSize: '16px', marginBottom: '6px', opacity: 0.5 }}>--</div>
            <div style={{ fontSize: '8px' }}>Click ANALYZE for AI assessment</div>
            <div style={{ fontSize: '6px', marginTop: '3px' }}>MITRE ATT&CK + CVE + APT intel</div>
          </div>
        )}
      </div>
    </div>
  );
}
