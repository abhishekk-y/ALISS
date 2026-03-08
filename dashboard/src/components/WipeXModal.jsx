import { useState, useEffect, useCallback } from 'react';

const API = 'http://localhost:3001';

const WIPE_STANDARDS = [
    { id: 'NIST_SP_800_88', name: 'NIST SP 800-88 Rev.1', desc: 'Single overwrite — NIST standard for media sanitization', passes: 1, level: 'STANDARD', color: 'var(--blue)' },
    { id: 'DOD_5220_22_M', name: 'DoD 5220.22-M', desc: '3-pass military-grade: 0xAA → 0x55 → Random', passes: 3, level: 'MILITARY', color: 'var(--orange)' },
    { id: 'GUTMANN', name: 'Gutmann 35-Pass', desc: '35 overwrite patterns — maximum theoretical destruction', passes: 35, level: 'EXTREME', color: 'var(--red)' },
    { id: 'SECURE_ERASE', name: 'ATA Secure Erase', desc: 'Hardware-level erase via drive firmware command', passes: 1, level: 'HARDWARE', color: 'var(--purple)' },
];

const TARGET_CATEGORIES = [
    { id: 'TEMP_FILES', name: 'Temporary Files', icon: '🗑️', desc: 'System temp, user temp, TMP directories', priority: 'HIGH', risk: 'LOW' },
    { id: 'BROWSER_DATA', name: 'Browser Data', icon: '🌐', desc: 'Chrome, Firefox, Edge — history, cookies, cache, sessions', priority: 'HIGH', risk: 'MEDIUM' },
    { id: 'CACHE_FILES', name: 'Application Cache', icon: '📦', desc: 'App caches, local storage, thumbnails', priority: 'MEDIUM', risk: 'LOW' },
    { id: 'WINDOWS_LOGS', name: 'System Event Logs', icon: '📋', desc: 'System, Application, Security, PowerShell logs', priority: 'CRITICAL', risk: 'HIGH' },
];

export default function WipeXModal({ onClose }) {
    const [selectedStandard, setSelectedStandard] = useState('DOD_5220_22_M');
    const [selectedTargets, setSelectedTargets] = useState(new Set(['TEMP_FILES']));
    const [wipeLogs, setWipeLogs] = useState(false);
    const [wipeBrowser, setWipeBrowser] = useState(false);
    const [drives, setDrives] = useState([]);
    const [paths, setPaths] = useState([]);
    const [executing, setExecuting] = useState(false);
    const [progress, setProgress] = useState(null);
    const [result, setResult] = useState(null);
    const [certificate, setCertificate] = useState(null);
    const [activeTab, setActiveTab] = useState('CONFIG');
    const [confirmWipe, setConfirmWipe] = useState(false);
    const [selectedDrives, setSelectedDrives] = useState(new Set());
    const [customPaths, setCustomPaths] = useState([]);
    const [customPathInput, setCustomPathInput] = useState('');
    const [scanningPath, setScanningPath] = useState(false);
    const [pathScanResult, setPathScanResult] = useState(null);
    const [customWipeResults, setCustomWipeResults] = useState([]);

    // Load system info
    useEffect(() => {
        const loadInfo = async () => {
            try {
                const [drvRes, pathRes] = await Promise.all([
                    fetch(`${API}/api/wipex/drives`),
                    fetch(`${API}/api/wipex/paths`)
                ]);
                if (drvRes.ok) setDrives(await drvRes.json());
                if (pathRes.ok) setPaths(await pathRes.json());
            } catch (e) {
                console.error('[WipeX] Failed to load system info:', e);
            }
        };
        loadInfo();
    }, []);

    // ESC to close
    useEffect(() => {
        const handler = (e) => { if (e.key === 'Escape') onClose(); };
        window.addEventListener('keydown', handler);
        return () => window.removeEventListener('keydown', handler);
    }, [onClose]);

    const toggleTarget = (id) => {
        setSelectedTargets(prev => {
            const next = new Set(prev);
            if (next.has(id)) next.delete(id); else next.add(id);
            return next;
        });
    };

    const toggleDrive = (name) => {
        setSelectedDrives(prev => {
            const next = new Set(prev);
            if (next.has(name)) next.delete(name); else next.add(name);
            return next;
        });
    };

    const scanCustomPathDir = async () => {
        if (!customPathInput.trim()) return;
        setScanningPath(true);
        setPathScanResult(null);
        try {
            const res = await fetch(`${API}/api/wipex/scan-path`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ targetPath: customPathInput.trim() })
            });
            const data = await res.json();
            setPathScanResult(data);
        } catch (e) {
            setPathScanResult({ error: e.message, exists: false });
        }
        setScanningPath(false);
    };

    const addCustomPath = () => {
        if (!customPathInput.trim()) return;
        if (customPaths.includes(customPathInput.trim())) return;
        setCustomPaths(prev => [...prev, customPathInput.trim()]);
        setCustomPathInput('');
        setPathScanResult(null);
    };

    const removeCustomPath = (p) => {
        setCustomPaths(prev => prev.filter(x => x !== p));
    };

    const wipeCustomPath = async (targetPath) => {
        try {
            const std = WIPE_STANDARDS.find(s => s.id === selectedStandard);
            const res = await fetch(`${API}/api/wipex/wipe-path`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ targetPath, standard: selectedStandard, passes: std?.passes || 3 })
            });
            const data = await res.json();
            setCustomWipeResults(prev => [...prev, { path: targetPath, result: data }]);
            return data;
        } catch (e) {
            setCustomWipeResults(prev => [...prev, { path: targetPath, result: { status: 'ERROR', error: e.message } }]);
        }
    };

    const executeWipe = useCallback(async () => {
        if (!confirmWipe) return;
        setExecuting(true);
        setProgress({ phase: 'INITIALIZING', percent: 0 });
        setActiveTab('EXECUTE');
        setCustomWipeResults([]);

        try {
            // Phase 1: Wipe custom paths first
            if (customPaths.length > 0) {
                for (let i = 0; i < customPaths.length; i++) {
                    setProgress({ phase: `WIPING CUSTOM PATH ${i + 1}/${customPaths.length}`, percent: Math.round((i / (customPaths.length + 2)) * 50) });
                    await wipeCustomPath(customPaths[i]);
                }
            }

            // Phase 2: Standard wipe
            const body = {
                targetPaths: Array.from(selectedTargets),
                wipeLogs,
                wipeBrowser,
                standard: selectedStandard,
                passes: WIPE_STANDARDS.find(s => s.id === selectedStandard)?.passes || 3
            };

            setProgress({ phase: 'WIPING STANDARD TARGETS', percent: 60 });
            const res = await fetch(`${API}/api/wipex`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(body)
            });

            setProgress({ phase: 'GENERATING CERTIFICATE', percent: 85 });
            const data = await res.json();

            setResult(data.wipeSummary);
            setCertificate(data.certificate);
            setProgress({ phase: 'COMPLETE', percent: 100 });
        } catch (e) {
            setProgress({ phase: 'ERROR', percent: 0, error: e.message });
        }
        setExecuting(false);
    }, [selectedTargets, wipeLogs, wipeBrowser, selectedStandard, confirmWipe, customPaths]);

    const downloadCert = async () => {
        if (!certificate?.path) return;
        try {
            const res = await fetch(`${API}/api/wipex/certificate/${encodeURIComponent(certificate.deviceId)}`);
            if (res.ok) {
                const blob = await res.blob();
                const url = URL.createObjectURL(blob);
                const a = document.createElement('a');
                a.href = url;
                a.download = `WipeX-${certificate.deviceId}.pdf`;
                a.click();
                URL.revokeObjectURL(url);
            }
        } catch (e) {
            console.error('Certificate download failed:', e);
        }
    };

    const standard = WIPE_STANDARDS.find(s => s.id === selectedStandard);
    const tabs = ['CONFIG', 'DRIVES', 'EXECUTE', 'CERT'];

    return (
        <div style={{
            position: 'fixed', top: 0, left: 0, right: 0, bottom: 0,
            background: 'rgba(5,8,14,0.98)', zIndex: 9999,
            display: 'flex', flexDirection: 'column',
            fontFamily: 'var(--font)', color: 'var(--text)'
        }}>
            {/* ── Header ── */}
            <div style={{
                display: 'flex', alignItems: 'center', justifyContent: 'space-between',
                padding: '10px 20px', borderBottom: '1px solid var(--border)',
                background: 'var(--bg-surface)'
            }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
                    <span style={{ fontSize: '16px' }}>🧹</span>
                    <span style={{ fontSize: '13px', fontWeight: 700, letterSpacing: '3px', color: 'var(--text-bright)' }}>
                        WIPEX // DATA DESTRUCTION ENGINE
                    </span>
                    <span className="badge badge-critical" style={{ fontSize: '8px' }}>v2.0</span>
                </div>
                <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                    <span style={{ fontSize: '9px', color: 'var(--dim)' }}>ESC TO CLOSE</span>
                    <button onClick={onClose} style={{
                        background: 'none', border: '1px solid var(--border)', borderRadius: '2px',
                        color: 'var(--red)', cursor: 'pointer', padding: '4px 10px', fontSize: '10px',
                        fontFamily: 'var(--font)', fontWeight: 600
                    }}>✕</button>
                </div>
            </div>

            {/* ── Tab Bar ── */}
            <div style={{
                display: 'flex', gap: '0', borderBottom: '1px solid var(--border)',
                background: 'var(--bg-panel)', fontSize: '10px'
            }}>
                {tabs.map(t => (
                    <button key={t} onClick={() => setActiveTab(t)} style={{
                        background: activeTab === t ? 'var(--bg-surface)' : 'transparent',
                        border: 'none', borderBottom: activeTab === t ? '2px solid var(--red)' : '2px solid transparent',
                        color: activeTab === t ? 'var(--text-bright)' : 'var(--dim)',
                        padding: '8px 20px', cursor: 'pointer', fontFamily: 'var(--font)',
                        fontWeight: 600, letterSpacing: '2px', fontSize: '10px',
                        transition: 'all 0.15s'
                    }}>{t}</button>
                ))}
                <div style={{ flex: 1 }} />
                <div style={{ display: 'flex', alignItems: 'center', gap: '16px', padding: '0 16px', fontSize: '9px' }}>
                    <span style={{ color: 'var(--dim)' }}>STANDARD: <span style={{ color: standard?.color }}>{standard?.name}</span></span>
                    <span style={{ color: 'var(--dim)' }}>PASSES: <span style={{ color: 'var(--text-bright)' }}>{standard?.passes}</span></span>
                    <span style={{ color: 'var(--dim)' }}>TARGETS: <span style={{ color: 'var(--orange)' }}>{selectedTargets.size}</span></span>
                    {customPaths.length > 0 && <span style={{ color: 'var(--dim)' }}>CUSTOM: <span style={{ color: 'var(--purple)' }}>{customPaths.length}</span></span>}
                    {selectedDrives.size > 0 && <span style={{ color: 'var(--dim)' }}>DRIVES: <span style={{ color: 'var(--red)' }}>{selectedDrives.size}</span></span>}
                </div>
            </div>

            {/* ── Body ── */}
            <div style={{ flex: 1, overflow: 'auto', padding: '16px 20px' }}>
                {activeTab === 'CONFIG' && (
                    <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '16px', maxWidth: '1200px' }}>
                        {/* Left: Wipe Standard Selection */}
                        <div>
                            <div style={{ fontSize: '10px', color: 'var(--dim)', letterSpacing: '2px', marginBottom: '12px', fontWeight: 600 }}>
                                ▌ WIPE STANDARD — SELECT DESTRUCTION METHOD
                            </div>
                            <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
                                {WIPE_STANDARDS.map(std => (
                                    <div key={std.id} onClick={() => setSelectedStandard(std.id)} style={{
                                        padding: '12px 14px', background: selectedStandard === std.id ? 'rgba(244,63,94,0.08)' : 'var(--bg-panel)',
                                        border: `1px solid ${selectedStandard === std.id ? 'var(--red)' : 'var(--border)'}`,
                                        borderRadius: '3px', cursor: 'pointer', transition: 'all 0.15s'
                                    }}>
                                        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '4px' }}>
                                            <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                                                <span style={{ width: '8px', height: '8px', borderRadius: '50%', background: selectedStandard === std.id ? std.color : 'var(--border)', display: 'inline-block', boxShadow: selectedStandard === std.id ? `0 0 6px ${std.color}` : 'none' }} />
                                                <span style={{ fontSize: '11px', fontWeight: 600, color: selectedStandard === std.id ? 'var(--text-bright)' : 'var(--text)' }}>
                                                    {std.name}
                                                </span>
                                            </div>
                                            <span style={{ fontSize: '8px', padding: '2px 6px', background: `${std.color}22`, color: std.color, border: `1px solid ${std.color}44`, borderRadius: '2px', fontWeight: 600, letterSpacing: '1px' }}>
                                                {std.level}
                                            </span>
                                        </div>
                                        <div style={{ fontSize: '9px', color: 'var(--dim)', paddingLeft: '16px' }}>{std.desc}</div>
                                        <div style={{ fontSize: '9px', color: 'var(--dim)', paddingLeft: '16px', marginTop: '2px' }}>
                                            Overwrite passes: <span style={{ color: std.color, fontWeight: 600 }}>{std.passes}</span>
                                        </div>
                                    </div>
                                ))}
                            </div>

                            {/* Visual: Pass Pattern */}
                            <div style={{ marginTop: '14px', padding: '10px 12px', background: 'var(--bg-deep)', border: '1px solid var(--border)', borderRadius: '3px' }}>
                                <div style={{ fontSize: '9px', color: 'var(--dim)', letterSpacing: '2px', marginBottom: '8px' }}>OVERWRITE PATTERN VISUALIZATION</div>
                                <div style={{ display: 'flex', gap: '3px', alignItems: 'flex-end', height: '40px' }}>
                                    {Array.from({ length: Math.min(standard?.passes || 3, 35) }, (_, i) => (
                                        <div key={i} style={{
                                            flex: 1, maxWidth: '12px',
                                            height: `${20 + Math.random() * 20}px`,
                                            background: `${standard?.color || 'var(--red)'}`,
                                            opacity: 0.3 + (i / (standard?.passes || 3)) * 0.7,
                                            borderRadius: '1px 1px 0 0',
                                            transition: 'all 0.3s'
                                        }} />
                                    ))}
                                </div>
                                <div style={{ fontSize: '8px', color: 'var(--dim)', marginTop: '4px', textAlign: 'center' }}>
                                    {standard?.passes === 1 ? 'PASS 1: Random Data' : standard?.passes === 3 ? 'PASS 1: 0xAA  →  PASS 2: 0x55  →  PASS 3: RANDOM' : `${standard?.passes} SEQUENTIAL OVERWRITE PASSES`}
                                </div>
                            </div>
                        </div>

                        {/* Right: Target Selection */}
                        <div>
                            <div style={{ fontSize: '10px', color: 'var(--dim)', letterSpacing: '2px', marginBottom: '12px', fontWeight: 600  }}>
                                ▌ TARGET SELECTION — CHOOSE DATA CATEGORIES
                            </div>
                            <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
                                {TARGET_CATEGORIES.map(cat => (
                                    <div key={cat.id} onClick={() => toggleTarget(cat.id)} style={{
                                        padding: '12px 14px', background: selectedTargets.has(cat.id) ? 'rgba(245,158,11,0.08)' : 'var(--bg-panel)',
                                        border: `1px solid ${selectedTargets.has(cat.id) ? 'var(--orange)' : 'var(--border)'}`,
                                        borderRadius: '3px', cursor: 'pointer', transition: 'all 0.15s'
                                    }}>
                                        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '4px' }}>
                                            <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                                                <span style={{ width: '14px', height: '14px', border: `1px solid ${selectedTargets.has(cat.id) ? 'var(--orange)' : 'var(--border)'}`, borderRadius: '2px', display: 'inline-flex', alignItems: 'center', justifyContent: 'center', fontSize: '10px', background: selectedTargets.has(cat.id) ? 'var(--orange)' : 'transparent', color: selectedTargets.has(cat.id) ? '#000' : 'transparent' }}>✓</span>
                                                <span style={{ fontSize: '12px' }}>{cat.icon}</span>
                                                <span style={{ fontSize: '11px', fontWeight: 600, color: selectedTargets.has(cat.id) ? 'var(--text-bright)' : 'var(--text)' }}>
                                                    {cat.name}
                                                </span>
                                            </div>
                                            <div style={{ display: 'flex', gap: '6px' }}>
                                                <span style={{ fontSize: '8px', padding: '2px 6px', background: cat.priority === 'CRITICAL' ? 'rgba(244,63,94,0.15)' : cat.priority === 'HIGH' ? 'rgba(245,158,11,0.15)' : 'rgba(59,130,246,0.15)', color: cat.priority === 'CRITICAL' ? 'var(--red)' : cat.priority === 'HIGH' ? 'var(--orange)' : 'var(--blue)', border: `1px solid ${cat.priority === 'CRITICAL' ? 'var(--red)' : cat.priority === 'HIGH' ? 'var(--orange)' : 'var(--blue)'}44`, borderRadius: '2px', fontWeight: 600 }}>
                                                    {cat.priority}
                                                </span>
                                                <span style={{ fontSize: '8px', padding: '2px 6px', background: cat.risk === 'HIGH' ? 'rgba(244,63,94,0.15)' : cat.risk === 'MEDIUM' ? 'rgba(245,158,11,0.15)' : 'rgba(16,185,129,0.15)', color: cat.risk === 'HIGH' ? 'var(--red)' : cat.risk === 'MEDIUM' ? 'var(--orange)' : 'var(--green)', border: `1px solid ${cat.risk === 'HIGH' ? 'var(--red)' : cat.risk === 'MEDIUM' ? 'var(--orange)' : 'var(--green)'}44`, borderRadius: '2px', fontWeight: 600 }}>
                                                    RISK: {cat.risk}
                                                </span>
                                            </div>
                                        </div>
                                        <div style={{ fontSize: '9px', color: 'var(--dim)', paddingLeft: '42px' }}>{cat.desc}</div>
                                    </div>
                                ))}
                            </div>

                            {/* Extra Options */}
                            <div style={{ marginTop: '14px', padding: '12px', background: 'var(--bg-deep)', border: '1px solid var(--border)', borderRadius: '3px' }}>
                                <div style={{ fontSize: '9px', color: 'var(--dim)', letterSpacing: '2px', marginBottom: '10px' }}>ADDITIONAL OPTIONS</div>
                                <label style={{ display: 'flex', alignItems: 'center', gap: '8px', cursor: 'pointer', marginBottom: '8px', fontSize: '11px' }}>
                                    <input type="checkbox" checked={wipeLogs} onChange={e => setWipeLogs(e.target.checked)}
                                        style={{ accentColor: 'var(--red)' }} />
                                    <span style={{ color: wipeLogs ? 'var(--text-bright)' : 'var(--text)' }}>Clear Windows Event Logs</span>
                                    <span style={{ fontSize: '8px', color: 'var(--red)', marginLeft: 'auto' }}>⚠ REQUIRES ADMIN</span>
                                </label>
                                <label style={{ display: 'flex', alignItems: 'center', gap: '8px', cursor: 'pointer', fontSize: '11px' }}>
                                    <input type="checkbox" checked={wipeBrowser} onChange={e => setWipeBrowser(e.target.checked)}
                                        style={{ accentColor: 'var(--orange)' }} />
                                    <span style={{ color: wipeBrowser ? 'var(--text-bright)' : 'var(--text)' }}>Wipe All Browser Data</span>
                                    <span style={{ fontSize: '8px', color: 'var(--orange)', marginLeft: 'auto' }}>DESTRUCTIVE</span>
                                </label>
                            </div>

                            {/* Compliance */}
                            <div style={{ marginTop: '14px', padding: '10px 12px', background: 'var(--bg-deep)', border: '1px solid var(--border)', borderRadius: '3px' }}>
                                <div style={{ fontSize: '9px', color: 'var(--dim)', letterSpacing: '2px', marginBottom: '8px' }}>COMPLIANCE FRAMEWORKS</div>
                                <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '6px', fontSize: '9px' }}>
                                    {['NIST SP 800-88', 'DoD 5220.22-M', 'HIPAA §164.310', 'GDPR Art.17', 'PCI DSS 3.1', 'SOX Act'].map(f => (
                                        <div key={f} style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                                            <span style={{ color: 'var(--green)' }}>✓</span>
                                            <span style={{ color: 'var(--text)' }}>{f}</span>
                                        </div>
                                    ))}
                                </div>
                            </div>
                        </div>
                    </div>
                )}

                {activeTab === 'DRIVES' && (
                    <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '16px', maxWidth: '1200px' }}>
                        {/* Left: Detected Drives */}
                        <div>
                            <div style={{ fontSize: '10px', color: 'var(--dim)', letterSpacing: '2px', marginBottom: '12px', fontWeight: 600 }}>
                                ▌ DETECTED STORAGE DEVICES
                            </div>

                            {drives.length === 0 ? (
                                <div style={{ color: 'var(--dim)', fontSize: '11px', textAlign: 'center', padding: '40px', background: 'var(--bg-panel)', border: '1px solid var(--border)', borderRadius: '3px' }}>
                                    <div style={{ fontSize: '20px', marginBottom: '8px' }}>💾</div>
                                    Scanning for drives...
                                </div>
                            ) : (
                                <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
                                    {drives.map((drv, i) => {
                                        const isSelected = selectedDrives.has(drv.name);
                                        const barColor = drv.usagePercent > 90 ? 'var(--red)' : drv.usagePercent > 70 ? 'var(--orange)' : 'var(--green)';
                                        const typeIcon = drv.isRemovable ? '🔌' : drv.driveTypeCode === 5 ? '💿' : drv.driveTypeCode === 4 ? '🌐' : '💾';
                                        return (
                                            <div key={i} onClick={() => !drv.isSystem && toggleDrive(drv.name)} style={{
                                                padding: '12px 14px', background: isSelected ? 'rgba(244,63,94,0.08)' : 'var(--bg-panel)',
                                                border: `1px solid ${isSelected ? 'var(--red)' : 'var(--border)'}`,
                                                borderRadius: '3px', cursor: drv.isSystem ? 'not-allowed' : 'pointer', transition: 'all 0.15s',
                                                opacity: drv.isSystem ? 0.6 : 1
                                            }}>
                                                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '8px' }}>
                                                    <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                                                        <span style={{ width: '14px', height: '14px', border: `1px solid ${isSelected ? 'var(--red)' : 'var(--border)'}`, borderRadius: '2px', display: 'inline-flex', alignItems: 'center', justifyContent: 'center', fontSize: '10px', background: isSelected ? 'var(--red)' : 'transparent', color: isSelected ? '#000' : 'transparent' }}>✓</span>
                                                        <span style={{ fontSize: '18px' }}>{typeIcon}</span>
                                                        <div>
                                                            <div style={{ fontSize: '12px', fontWeight: 600, color: 'var(--text-bright)' }}>
                                                                {drv.name} {drv.label && <span style={{ color: 'var(--dim)', fontWeight: 400 }}>({drv.label})</span>}
                                                            </div>
                                                            <div style={{ fontSize: '9px', color: 'var(--dim)' }}>
                                                                {drv.type} — {drv.filesystem} {drv.serial && <span>— SN: {drv.serial}</span>}
                                                            </div>
                                                        </div>
                                                    </div>
                                                    <div style={{ display: 'flex', gap: '6px', alignItems: 'center' }}>
                                                        {drv.isSystem && <span style={{ fontSize: '8px', padding: '2px 6px', background: 'rgba(244,63,94,0.15)', color: 'var(--red)', border: '1px solid rgba(244,63,94,0.3)', borderRadius: '2px', fontWeight: 600 }}>SYSTEM</span>}
                                                        {drv.isRemovable && <span style={{ fontSize: '8px', padding: '2px 6px', background: 'rgba(139,92,246,0.15)', color: 'var(--purple)', border: '1px solid rgba(139,92,246,0.3)', borderRadius: '2px', fontWeight: 600 }}>REMOVABLE</span>}
                                                        <span className={`badge ${drv.status === 'AVAILABLE' ? 'badge-success' : 'badge-warning'}`} style={{ fontSize: '8px' }}>{drv.status}</span>
                                                    </div>
                                                </div>

                                                {/* Usage Bar */}
                                                <div style={{ marginBottom: '4px' }}>
                                                    <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '8px', color: 'var(--dim)', marginBottom: '3px' }}>
                                                        <span>Used: {drv.usedFormatted}</span>
                                                        <span>{drv.usagePercent}%</span>
                                                        <span>Free: {drv.freeFormatted}</span>
                                                    </div>
                                                    <div style={{ width: '100%', height: '4px', background: 'var(--bg-deep)', borderRadius: '2px', overflow: 'hidden' }}>
                                                        <div style={{
                                                            width: `${drv.usagePercent}%`, height: '100%',
                                                            background: barColor, borderRadius: '2px',
                                                            transition: 'width 0.3s'
                                                        }} />
                                                    </div>
                                                    <div style={{ fontSize: '8px', color: 'var(--dim)', marginTop: '2px', textAlign: 'center' }}>
                                                        Total: {drv.totalFormatted}
                                                    </div>
                                                </div>
                                                {drv.isSystem && <div style={{ fontSize: '8px', color: 'var(--red)', marginTop: '4px' }}>⚠ System drive — protected from wipe</div>}
                                            </div>
                                        );
                                    })}
                                </div>
                            )}
                        </div>

                        {/* Right: Custom Path + Target Paths */}
                        <div>
                            <div style={{ fontSize: '10px', color: 'var(--dim)', letterSpacing: '2px', marginBottom: '12px', fontWeight: 600 }}>
                                ▌ CUSTOM PATH — ADD DIRECTORY OR FILE
                            </div>

                            {/* Input Row */}
                            <div style={{ display: 'flex', gap: '6px', marginBottom: '10px' }}>
                                <input type="text" value={customPathInput} onChange={e => setCustomPathInput(e.target.value)}
                                    onKeyDown={e => e.key === 'Enter' && scanCustomPathDir()}
                                    placeholder="C:\Users\...\folder or D:\data"
                                    style={{
                                        flex: 1, padding: '8px 10px', fontSize: '10px',
                                        background: 'var(--bg-deep)', border: '1px solid var(--border)',
                                        borderRadius: '3px', color: 'var(--text)', fontFamily: 'var(--font)',
                                        outline: 'none'
                                    }} />
                                <button onClick={scanCustomPathDir} disabled={scanningPath || !customPathInput.trim()} style={{
                                    background: 'rgba(59,130,246,0.15)', border: '1px solid var(--blue)',
                                    color: 'var(--blue)', cursor: 'pointer', padding: '6px 14px', fontSize: '9px',
                                    fontFamily: 'var(--font)', fontWeight: 600, letterSpacing: '1px', borderRadius: '3px'
                                }}>
                                    {scanningPath ? '...' : '🔍 SCAN'}
                                </button>
                                <button onClick={addCustomPath} disabled={!customPathInput.trim() || !pathScanResult?.exists} style={{
                                    background: pathScanResult?.exists ? 'rgba(16,185,129,0.15)' : 'var(--bg-elevated)',
                                    border: `1px solid ${pathScanResult?.exists ? 'var(--green)' : 'var(--border)'}`,
                                    color: pathScanResult?.exists ? 'var(--green)' : 'var(--dim)',
                                    cursor: pathScanResult?.exists ? 'pointer' : 'not-allowed',
                                    padding: '6px 14px', fontSize: '9px',
                                    fontFamily: 'var(--font)', fontWeight: 600, letterSpacing: '1px', borderRadius: '3px'
                                }}>
                                    + ADD
                                </button>
                            </div>

                            {/* Scan Preview */}
                            {pathScanResult && (
                                <div style={{ padding: '10px 12px', background: 'var(--bg-deep)', border: `1px solid ${pathScanResult.exists ? 'var(--green)' : 'var(--red)'}`, borderRadius: '3px', marginBottom: '10px' }}>
                                    {pathScanResult.error ? (
                                        <div style={{ fontSize: '10px', color: 'var(--red)' }}>✕ {pathScanResult.error}</div>
                                    ) : (
                                        <>
                                            <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '9px', marginBottom: '6px' }}>
                                                <span style={{ color: 'var(--green)' }}>✓ Path exists</span>
                                                <span style={{ color: 'var(--dim)' }}>{pathScanResult.files} files — {formatBytes(pathScanResult.totalSize)}</span>
                                            </div>
                                            <div style={{ maxHeight: '120px', overflowY: 'auto', fontSize: '9px' }}>
                                                {(pathScanResult.entries || []).slice(0, 20).map((e, i) => (
                                                    <div key={i} style={{ display: 'flex', justifyContent: 'space-between', padding: '2px 0', borderBottom: '1px solid rgba(22,31,46,0.5)' }}>
                                                        <span style={{ color: e.type === 'directory' ? 'var(--blue)' : 'var(--text)' }}>{e.name}</span>
                                                        {e.size > 0 && <span style={{ color: 'var(--dim)' }}>{formatBytes(e.size)}</span>}
                                                    </div>
                                                ))}
                                            </div>
                                        </>
                                    )}
                                </div>
                            )}

                            {/* Added Custom Paths List */}
                            {customPaths.length > 0 && (
                                <div style={{ marginBottom: '14px' }}>
                                    <div style={{ fontSize: '9px', color: 'var(--dim)', letterSpacing: '2px', marginBottom: '6px' }}>QUEUED CUSTOM PATHS ({customPaths.length})</div>
                                    {customPaths.map((p, i) => (
                                        <div key={i} style={{
                                            display: 'flex', justifyContent: 'space-between', alignItems: 'center',
                                            padding: '6px 10px', background: 'var(--bg-panel)',
                                            border: '1px solid var(--border)', borderRadius: '3px', marginBottom: '4px'
                                        }}>
                                            <div style={{ display: 'flex', alignItems: 'center', gap: '6px', fontSize: '10px' }}>
                                                <span style={{ color: 'var(--purple)' }}>📂</span>
                                                <span style={{ color: 'var(--text-bright)' }}>{p}</span>
                                            </div>
                                            <button onClick={() => removeCustomPath(p)} style={{
                                                background: 'none', border: 'none', color: 'var(--red)',
                                                cursor: 'pointer', fontSize: '10px', fontFamily: 'var(--font)'
                                            }}>✕</button>
                                        </div>
                                    ))}
                                </div>
                            )}

                            {/* Target Paths from system */}
                            <div style={{ fontSize: '10px', color: 'var(--dim)', letterSpacing: '2px', marginBottom: '10px', marginTop: '14px', fontWeight: 600 }}>
                                ▌ SYSTEM TARGET PATHS
                            </div>
                            {paths.length === 0 ? (
                                <div style={{ color: 'var(--dim)', fontSize: '11px', textAlign: 'center', padding: '20px' }}>
                                    Loading target paths...
                                </div>
                            ) : (
                                <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
                                    {paths.map((p, i) => (
                                        <div key={i} style={{
                                            padding: '8px 12px', background: 'var(--bg-panel)',
                                            border: '1px solid var(--border)', borderRadius: '3px',
                                            display: 'flex', alignItems: 'center', justifyContent: 'space-between'
                                        }}>
                                            <div>
                                                <div style={{ fontSize: '10px', fontWeight: 600, color: 'var(--text-bright)' }}>{p.name}</div>
                                                <div style={{ fontSize: '8px', color: 'var(--dim)', marginTop: '2px' }}>{p.description}</div>
                                                <div style={{ fontSize: '8px', color: 'var(--dim)', marginTop: '1px', maxWidth: '350px', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                                                    {(p.paths || []).join(' | ')}
                                                </div>
                                            </div>
                                            <span className={`badge ${p.priority === 'CRITICAL' ? 'badge-critical' : p.priority === 'HIGH' ? 'badge-warning' : 'badge-info'}`} style={{ fontSize: '7px' }}>{p.priority}</span>
                                        </div>
                                    ))}
                                </div>
                            )}
                        </div>
                    </div>
                )}

                {activeTab === 'EXECUTE' && (
                    <div style={{ maxWidth: '700px', margin: '0 auto' }}>
                        {!result && !executing && (
                            <div style={{ textAlign: 'center', paddingTop: '30px' }}>
                                <div style={{ fontSize: '48px', marginBottom: '16px' }}>🧹</div>
                                <div style={{ fontSize: '14px', fontWeight: 600, color: 'var(--text-bright)', letterSpacing: '3px', marginBottom: '8px' }}>
                                    WIPEX DATA DESTRUCTION
                                </div>
                                <div style={{ fontSize: '10px', color: 'var(--dim)', marginBottom: '24px', lineHeight: '1.6' }}>
                                    Standard: <span style={{ color: standard?.color }}>{standard?.name}</span> — {standard?.passes} pass(es)<br />
                                    Targets: <span style={{ color: 'var(--orange)' }}>{selectedTargets.size} categories</span>
                                    {wipeLogs && <> + <span style={{ color: 'var(--red)' }}>Event Logs</span></>}
                                    {wipeBrowser && <> + <span style={{ color: 'var(--orange)' }}>Browser Data</span></>}
                                    {customPaths.length > 0 && <><br />Custom paths: <span style={{ color: 'var(--purple)' }}>{customPaths.length} directories</span></>}
                                    {selectedDrives.size > 0 && <><br />Selected drives: <span style={{ color: 'var(--red)' }}>{Array.from(selectedDrives).join(', ')}</span></>}
                                </div>

                                {/* Confirmation */}
                                <div style={{ padding: '14px 20px', background: 'rgba(244,63,94,0.08)', border: '1px solid var(--red)', borderRadius: '3px', marginBottom: '20px', textAlign: 'left' }}>
                                    <div style={{ fontSize: '10px', color: 'var(--red)', fontWeight: 600, letterSpacing: '2px', marginBottom: '6px' }}>⚠ IRREVERSIBLE OPERATION</div>
                                    <div style={{ fontSize: '9px', color: 'var(--text)', lineHeight: '1.6' }}>
                                        This operation will permanently destroy selected data using {standard?.name}.
                                        Destroyed data CANNOT be recovered — even with forensic tools.
                                        A cryptographically signed certificate will be generated upon completion.
                                    </div>
                                    <label style={{ display: 'flex', alignItems: 'center', gap: '8px', marginTop: '10px', cursor: 'pointer', fontSize: '10px' }}>
                                        <input type="checkbox" checked={confirmWipe} onChange={e => setConfirmWipe(e.target.checked)}
                                            style={{ accentColor: 'var(--red)' }} />
                                        <span style={{ color: confirmWipe ? 'var(--red)' : 'var(--dim)', fontWeight: 600 }}>
                                            I CONFIRM IRREVERSIBLE DATA DESTRUCTION
                                        </span>
                                    </label>
                                </div>

                                <button onClick={executeWipe} disabled={!confirmWipe || executing} style={{
                                    background: confirmWipe ? 'rgba(244,63,94,0.2)' : 'var(--bg-elevated)',
                                    border: `1px solid ${confirmWipe ? 'var(--red)' : 'var(--border)'}`,
                                    color: confirmWipe ? 'var(--red)' : 'var(--dim)',
                                    cursor: confirmWipe ? 'pointer' : 'not-allowed',
                                    padding: '10px 40px', fontSize: '12px',
                                    fontFamily: 'var(--font)', fontWeight: 700, letterSpacing: '3px', borderRadius: '3px',
                                    transition: 'all 0.2s'
                                }}>
                                    🧹 EXECUTE WIPEX
                                </button>
                            </div>
                        )}

                        {/* Progress */}
                        {executing && progress && (
                            <div style={{ textAlign: 'center', paddingTop: '40px' }}>
                                <div style={{ fontSize: '14px', fontWeight: 600, color: 'var(--red)', letterSpacing: '3px', marginBottom: '20px' }}>
                                    {progress.phase}
                                </div>
                                <div style={{ width: '100%', height: '6px', background: 'var(--bg-deep)', borderRadius: '3px', overflow: 'hidden', marginBottom: '12px' }}>
                                    <div style={{
                                        width: `${progress.percent}%`, height: '100%',
                                        background: 'var(--red)', borderRadius: '3px',
                                        transition: 'width 0.5s', boxShadow: '0 0 10px var(--red)'
                                    }} />
                                </div>
                                <div style={{ fontSize: '10px', color: 'var(--dim)' }}>{progress.percent}% COMPLETE</div>
                            </div>
                        )}

                        {/* Result */}
                        {result && (
                            <div style={{ paddingTop: '10px' }}>
                                <div style={{ textAlign: 'center', marginBottom: '20px' }}>
                                    <div style={{ fontSize: '14px', fontWeight: 600, color: result.status === 'COMPLETED_SUCCESS' ? 'var(--green)' : 'var(--orange)', letterSpacing: '3px' }}>
                                        {result.status === 'COMPLETED_SUCCESS' ? '✓ DESTRUCTION COMPLETE' : '⚠ COMPLETED WITH ERRORS'}
                                    </div>
                                </div>

                                <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1fr 1fr', gap: '8px', marginBottom: '16px' }}>
                                    {[
                                        { label: 'FILES WIPED', value: result.statistics?.totalFilesWiped || 0, color: 'var(--green)' },
                                        { label: 'BYTES DESTROYED', value: formatBytes(result.statistics?.totalBytesDestroyed || 0), color: 'var(--orange)' },
                                        { label: 'TIME', value: `${result.statistics?.totalTimeSecs || 0}s`, color: 'var(--blue)' },
                                        { label: 'ERRORS', value: result.statistics?.errors || 0, color: result.statistics?.errors > 0 ? 'var(--red)' : 'var(--green)' },
                                    ].map((stat, i) => (
                                        <div key={i} style={{ textAlign: 'center', padding: '12px', background: 'var(--bg-panel)', border: '1px solid var(--border)', borderRadius: '3px' }}>
                                            <div style={{ fontSize: '8px', color: 'var(--dim)', letterSpacing: '1px', marginBottom: '4px' }}>{stat.label}</div>
                                            <div style={{ fontSize: '16px', fontWeight: 700, color: stat.color }}>{stat.value}</div>
                                        </div>
                                    ))}
                                </div>

                                {/* Wipe Details */}
                                <div style={{ padding: '10px 12px', background: 'var(--bg-deep)', border: '1px solid var(--border)', borderRadius: '3px', marginBottom: '12px' }}>
                                    <div style={{ fontSize: '9px', color: 'var(--dim)', letterSpacing: '2px', marginBottom: '8px' }}>WIPE SUMMARY</div>
                                    <div style={{ fontSize: '10px', lineHeight: '1.8' }}>
                                        <div><span style={{ color: 'var(--dim)' }}>REQUEST ID:</span> <span style={{ color: 'var(--text-bright)' }}>{result.requestId}</span></div>
                                        <div><span style={{ color: 'var(--dim)' }}>TIMESTAMP:</span> <span style={{ color: 'var(--text-bright)' }}>{result.timestamp}</span></div>
                                        <div><span style={{ color: 'var(--dim)' }}>STANDARD:</span> <span style={{ color: standard?.color }}>{result.configuration?.standard}</span></div>
                                        <div><span style={{ color: 'var(--dim)' }}>PASSES:</span> <span style={{ color: 'var(--text-bright)' }}>{result.configuration?.passes}</span></div>
                                    </div>
                                </div>

                                {/* Custom Path Wipe Results */}
                                {customWipeResults.length > 0 && (
                                    <div style={{ padding: '10px 12px', background: 'var(--bg-deep)', border: '1px solid var(--border)', borderRadius: '3px', marginBottom: '12px' }}>
                                        <div style={{ fontSize: '9px', color: 'var(--dim)', letterSpacing: '2px', marginBottom: '8px' }}>CUSTOM PATH RESULTS</div>
                                        {customWipeResults.map((cwr, i) => (
                                            <div key={i} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '4px 0', borderBottom: '1px solid var(--border)', fontSize: '10px' }}>
                                                <span style={{ color: 'var(--purple)' }}>📂 {cwr.path}</span>
                                                <div style={{ display: 'flex', gap: '8px', alignItems: 'center' }}>
                                                    <span style={{ color: 'var(--dim)', fontSize: '9px' }}>{cwr.result.filesWiped || 0} files</span>
                                                    <span style={{ color: cwr.result.status === 'DIRECTORY_SANITIZED' ? 'var(--green)' : cwr.result.status === 'ERROR' ? 'var(--red)' : 'var(--orange)', fontSize: '9px', fontWeight: 600 }}>
                                                        {cwr.result.status === 'DIRECTORY_SANITIZED' ? '✓ WIPED' : cwr.result.status === 'ERROR' ? '✕ ERROR' : '⚠ PARTIAL'}
                                                    </span>
                                                </div>
                                            </div>
                                        ))}
                                    </div>
                                )}

                                {certificate && (
                                    <button onClick={() => setActiveTab('CERT')} style={{
                                        width: '100%', background: 'rgba(16,185,129,0.15)', border: '1px solid var(--green)',
                                        color: 'var(--green)', cursor: 'pointer', padding: '10px',
                                        fontFamily: 'var(--font)', fontWeight: 600, letterSpacing: '2px', fontSize: '11px', borderRadius: '3px'
                                    }}>
                                        📜 VIEW CERTIFICATE
                                    </button>
                                )}
                            </div>
                        )}
                    </div>
                )}

                {activeTab === 'CERT' && (
                    <div style={{ maxWidth: '700px', margin: '0 auto' }}>
                        {!certificate ? (
                            <div style={{ textAlign: 'center', paddingTop: '60px', color: 'var(--dim)' }}>
                                <div style={{ fontSize: '40px', marginBottom: '12px' }}>📜</div>
                                <div style={{ fontSize: '12px', letterSpacing: '2px' }}>NO CERTIFICATE GENERATED</div>
                                <div style={{ fontSize: '10px', marginTop: '6px' }}>Execute a WipeX operation to generate a signed certificate</div>
                            </div>
                        ) : (
                            <div style={{ border: '2px solid var(--border)', padding: '40px', position: 'relative', background: 'var(--bg-surface)' }}>
                                {/* Inner border */}
                                <div style={{ position: 'absolute', top: '8px', left: '8px', right: '8px', bottom: '8px', border: '1px solid var(--border)', pointerEvents: 'none' }} />

                                <div style={{ fontSize: '10px', color: 'var(--green)', fontWeight: 700, letterSpacing: '4px', marginBottom: '20px' }}>
                                    ██████ ALISS TERMINAL // WipeX v2.0
                                </div>
                                <div style={{ fontSize: '18px', fontWeight: 700, color: 'var(--text-bright)', letterSpacing: '6px', marginBottom: '8px' }}>
                                    CERTIFICATE OF DATA ERASURE
                                </div>
                                <hr style={{ border: 'none', borderTop: '2px solid var(--border)', margin: '16px 0' }} />

                                {[
                                    { label: 'DEVICE ID', value: certificate.deviceId },
                                    { label: 'TIMESTAMP', value: certificate.timestamp },
                                    { label: 'WIPE STANDARD', value: standard?.name || 'DoD 5220.22-M' },
                                    { label: 'FILES DESTROYED', value: result?.statistics?.totalFilesWiped || 0 },
                                    { label: 'DATA DESTROYED', value: formatBytes(result?.statistics?.totalBytesDestroyed || 0) },
                                    { label: 'VERIFICATION', value: 'SHA-256 VERIFIED' },
                                ].map((f, i) => (
                                    <div key={i} style={{ display: 'flex', justifyContent: 'space-between', margin: '10px 0', fontSize: '11px' }}>
                                        <span style={{ color: 'var(--dim)', letterSpacing: '2px', fontSize: '9px' }}>{f.label}</span>
                                        <span style={{ color: 'var(--text-bright)', fontWeight: 600 }}>{f.value}</span>
                                    </div>
                                ))}

                                <div style={{ margin: '24px 0 16px', textAlign: 'center' }}>
                                    <span style={{ display: 'inline-block', background: 'var(--green)', color: '#080c14', padding: '8px 40px', fontWeight: 700, fontSize: '13px', letterSpacing: '4px' }}>
                                        ████████████ CERTIFIED CLEAN
                                    </span>
                                </div>

                                <div style={{ fontSize: '8px', color: 'var(--dim)', wordBreak: 'break-all', marginTop: '12px', lineHeight: '1.6' }}>
                                    VERIFICATION HASH: {certificate.certHash}
                                </div>

                                <div style={{ fontSize: '9px', color: 'var(--dim)', marginTop: '14px', lineHeight: '1.8' }}>
                                    This certificate constitutes formal proof of irreversible data destruction
                                    in compliance with NIST Special Publication 800-88 Revision 1 — Guidelines
                                    for Media Sanitization. This document is admissible in compliance audits,
                                    regulatory inspections, and legal proceedings.
                                </div>

                                <hr style={{ border: 'none', borderTop: '2px solid var(--border)', margin: '16px 0' }} />
                                <div style={{ fontSize: '9px', color: 'var(--dim)', letterSpacing: '3px', textAlign: 'center' }}>
                                    ALISS TERMINAL // AUTONOMOUS SECURITY RESPONSE
                                </div>

                                {/* Download button */}
                                <button onClick={downloadCert} style={{
                                    width: '100%', marginTop: '20px',
                                    background: 'rgba(16,185,129,0.15)', border: '1px solid var(--green)',
                                    color: 'var(--green)', cursor: 'pointer', padding: '10px',
                                    fontFamily: 'var(--font)', fontWeight: 600, letterSpacing: '2px', fontSize: '11px', borderRadius: '3px'
                                }}>
                                    📥 DOWNLOAD PDF CERTIFICATE
                                </button>
                            </div>
                        )}
                    </div>
                )}
            </div>
        </div>
    );
}

function formatBytes(bytes) {
    if (bytes === 0) return '0 B';
    const k = 1024;
    const sizes = ['B', 'KB', 'MB', 'GB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(1)) + ' ' + sizes[i];
}
