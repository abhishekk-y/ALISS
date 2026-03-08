import { useEffect, useRef, useState, useCallback } from 'react';

export default function AegisEye({ physicalStatus, aegisXStatus, realThreats = [], threatAssessment = null, metrics = null, sendMessage }) {
    const videoRef = useRef(null);
    const canvasRef = useRef(null);
    const [webcamActive, setWebcamActive] = useState(false);
    const [activeTab, setActiveTab] = useState('feed'); // 'feed', 'zones', 'analysis', 'stats'
    const [vlmProcessing, setVlmProcessing] = useState(false);
    const [detectionHistory, setDetectionHistory] = useState([]);
    const [isExpanded, setIsExpanded] = useState(false);

    // Multi-camera state
    const [cameras, setCameras] = useState([]); // Available camera devices
    const [activeCameras, setActiveCameras] = useState([]); // { id, deviceId, label, stream, videoRef, active }
    const [selectedCameraIdx, setSelectedCameraIdx] = useState(0); // Currently viewed camera in main feed
    const [showAddCamera, setShowAddCamera] = useState(false);

    const physical = physicalStatus || {};
    const aegisX = aegisXStatus || {};

    // Derive real values from live data
    const vehiclesDetected = aegisX?.vlm?.vehiclesDetected ?? physical.vehiclesDetected ?? 0;
    const vlmProcessingTime = aegisX?.vlm?.processingTime || null;
    const correlationLog = aegisX?.correlationLog || physical.correlationLog || [];
    const avgConfidenceCalc = anomalies => anomalies.length > 0
        ? Math.round(anomalies.reduce((s, a) => s + (a.confidence || 80), 0) / anomalies.length)
        : null;

    const zones = physical.zones || [
        { id: 'Z1', name: 'SERVER ROOM', status: 'SECURE', access: 'RESTRICTED' },
        { id: 'Z2', name: 'MAIN ENTRANCE', status: 'SECURE', access: 'OPEN' },
        { id: 'Z3', name: 'DATA CENTER', status: 'SECURE', access: 'RESTRICTED' },
        { id: 'Z4', name: 'NETWORK CLOSET', status: 'SECURE', access: 'RESTRICTED' }
    ];

    const correlationLogRef = aegisX?.correlationLog || physical.correlationLog || [];
    const personsDetected = physical.personsDetected || 0;
    const anomalies = physical.anomalies || [];
    const currentState = physical.state || 'MONITORING';
    const vlmStatus = physical.vlmStatus || 'IDLE';
    const isLockdown = currentState === 'LOCKDOWN' || physical.gates === 'LOCKED';
    const isCorrelating = currentState === 'CORRELATING' || currentState === 'ALERT';

    const [camError, setCamError] = useState(null);
    const streamRef = useRef(null);

    // Enumerate available cameras
    const enumerateCameras = useCallback(async () => {
        try {
            const devices = await navigator.mediaDevices.enumerateDevices();
            const videoDevices = devices.filter(d => d.kind === 'videoinput');
            setCameras(videoDevices);
            return videoDevices;
        } catch (e) {
            console.log('[AEGIS-X] Cannot enumerate devices:', e.message);
            return [];
        }
    }, []);

    // Add a camera feed by deviceId
    const addCamera = useCallback(async (deviceId, label) => {
        try {
            const stream = await navigator.mediaDevices.getUserMedia({
                video: { deviceId: { exact: deviceId }, width: { ideal: 640 }, height: { ideal: 480 } }
            });
            const camId = `cam-${Date.now()}`;
            setActiveCameras(prev => [...prev, {
                id: camId,
                deviceId,
                label: label || `Camera ${prev.length + 1}`,
                stream,
                active: true
            }]);
            setShowAddCamera(false);
            return camId;
        } catch (e) {
            console.error('[AEGIS-X] Failed to add camera:', e.message);
            return null;
        }
    }, []);

    // Remove a camera feed
    const removeCamera = useCallback((camId) => {
        setActiveCameras(prev => {
            const cam = prev.find(c => c.id === camId);
            if (cam?.stream) cam.stream.getTracks().forEach(t => t.stop());
            const next = prev.filter(c => c.id !== camId);
            if (selectedCameraIdx >= next.length && next.length > 0) setSelectedCameraIdx(next.length - 1);
            return next;
        });
    }, [selectedCameraIdx]);

    // Start primary webcam on mount
    useEffect(() => {
        let cancelled = false;
        async function startWebcam() {
            try {
                const stream = await navigator.mediaDevices.getUserMedia({
                    video: { width: { ideal: 640 }, height: { ideal: 480 }, facingMode: 'user' }
                });
                if (cancelled) { stream.getTracks().forEach(t => t.stop()); return; }
                streamRef.current = stream;
                if (videoRef.current) {
                    videoRef.current.srcObject = stream;
                    await videoRef.current.play();
                }
                setWebcamActive(true);
                setCamError(null);

                // Get device info and add to activeCameras
                const track = stream.getVideoTracks()[0];
                const settings = track.getSettings();
                setActiveCameras([{
                    id: 'cam-primary',
                    deviceId: settings.deviceId || 'default',
                    label: track.label || 'Primary Camera',
                    stream,
                    active: true
                }]);

                // Enumerate all cameras
                await enumerateCameras();
            } catch (e) {
                console.log('[AEGIS-X] Webcam not available:', e.name);
                setCamError(e.name === 'NotAllowedError' ? 'Camera permission denied' :
                    e.name === 'NotFoundError' ? 'No camera found' : e.message);
                setWebcamActive(false);
                await enumerateCameras();
            }
        }
        startWebcam();
        return () => {
            cancelled = true;
            if (streamRef.current) {
                streamRef.current.getTracks().forEach(t => t.stop());
                streamRef.current = null;
            }
        };
    }, [enumerateCameras]);

    // Animation state via refs (no setState jank)
    const scanLineRef = useRef(0);
    const simFrameRef = useRef(0);
    const fpsRef = useRef(24);
    const rafRef = useRef(null);

    // Canvas HUD draw loop via requestAnimationFrame
    useEffect(() => {
        let lastDraw = 0;
        function draw(ts) {
            rafRef.current = requestAnimationFrame(draw);
            if (ts - lastDraw < 33) return; // cap at ~30fps
            lastDraw = ts;

            scanLineRef.current = (scanLineRef.current + 2) % 100;
            simFrameRef.current++;
            if (simFrameRef.current % 20 === 0) fpsRef.current = 22 + Math.floor(Math.random() * 5);

            const canvas = canvasRef.current;
            if (!canvas) return;
            const ctx = canvas.getContext('2d');
            const w = canvas.width;
            const h = canvas.height;
            const _scanLine = scanLineRef.current;
            const _simFrame = simFrameRef.current;
            const _fps = fpsRef.current;

            ctx.clearRect(0, 0, w, h);

            if (!webcamActive) {
                // Thermal gradient background
                const gradient = ctx.createLinearGradient(0, 0, 0, h);
                gradient.addColorStop(0, '#0a0f1f');
                gradient.addColorStop(0.5, '#050a12');
                gradient.addColorStop(1, '#000507');
                ctx.fillStyle = gradient;
                ctx.fillRect(0, 0, w, h);

                // Surveillance grid
                ctx.strokeStyle = 'rgba(59,130,246,0.12)';
                ctx.lineWidth = 0.5;
                for (let x = 0; x < w; x += 16) {
                    ctx.beginPath(); ctx.moveTo(x, 0); ctx.lineTo(x, h); ctx.stroke();
                }
                for (let y = 0; y < h; y += 16) {
                    ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(w, y); ctx.stroke();
                }

                // Perimeter
                ctx.strokeStyle = isLockdown ? 'rgba(244,63,94,0.5)' : 'rgba(30,144,255,0.4)';
                ctx.lineWidth = 2;
                ctx.strokeRect(15, 15, w - 30, h - 30);

                // Thermal heatmap
                const rackTemps = [
                    { x: 35, y: 35, temp: 45 + Math.sin(_simFrame * 0.02) * 5 },
                    { x: 75, y: 35, temp: 52 + Math.sin(_simFrame * 0.015) * 8 },
                    { x: 115, y: 35, temp: 48 + Math.sin(_simFrame * 0.018) * 6 },
                    { x: 155, y: 35, temp: 50 + Math.sin(_simFrame * 0.012) * 7 },
                    { x: 35, y: 90, temp: 55 + Math.sin(_simFrame * 0.025) * 4 },
                    { x: 155, y: 90, temp: 46 + Math.sin(_simFrame * 0.02) * 5 }
                ];
                rackTemps.forEach(rack => {
                    const hot = rack.temp > 50;
                    const heatColor = hot ? `rgba(255,${Math.max(0, 200 - (rack.temp-50)*10)},0,0.7)` : `rgba(0,${Math.min(255, 150 + rack.temp*2)},${Math.min(255, 200 + rack.temp)},0.6)`;
                    const thermalGrad = ctx.createRadialGradient(rack.x, rack.y, 2, rack.x, rack.y, 12);
                    thermalGrad.addColorStop(0, heatColor);
                    thermalGrad.addColorStop(1, 'rgba(0,0,0,0)');
                    ctx.fillStyle = thermalGrad;
                    ctx.fillRect(rack.x - 12, rack.y - 12, 24, 24);
                    ctx.font = 'bold 7px IBM Plex Mono';
                    ctx.fillStyle = hot ? '#ff6b00' : '#00ff88';
                    ctx.textAlign = 'center';
                    ctx.fillText(`${rack.temp.toFixed(1)}°C`, rack.x, rack.y + 14);
                });

                // Infrastructure status
                ctx.fillStyle = '#10b981';
                ctx.font = '6px IBM Plex Mono';
                ctx.textAlign = 'left';
                ctx.fillText('NET: ACTIVE', 20, h - 40);
                ctx.fillText('PWR: NOMINAL', 80, h - 40);
                ctx.fillText('COOL: OPTIMAL', 160, h - 40);

                // Security door
                ctx.strokeStyle = isLockdown ? '#f43f5e' : '#10b981';
                ctx.lineWidth = 2.5;
                const doorX = w - 35, doorY = h - 55;
                ctx.strokeRect(doorX, doorY, 25, 35);
                ctx.fillStyle = isLockdown ? 'rgba(244,63,94,0.2)' : 'rgba(16,185,129,0.15)';
                ctx.fillRect(doorX, doorY, 25, 35);
                ctx.font = '7px IBM Plex Mono';
                ctx.fillStyle = isLockdown ? '#f43f5e' : '#10b981';
                ctx.fillText(isLockdown ? 'LOCK' : 'OPEN', doorX - 2, doorY + 20);

                // Simulated person motion (no cam fallback)
                if (personsDetected > 0 || _simFrame % 200 < 60) {
                    for (let p = 0; p < Math.max(personsDetected, 1); p++) {
                        const px = 100 + Math.sin(_simFrame * 0.01 + p) * 50;
                        const py = 90 + Math.cos(_simFrame * 0.008 + p) * 40;
                        ctx.strokeStyle = isLockdown ? '#f43f5e' : '#f59e0b';
                        ctx.lineWidth = 1.5;
                        ctx.strokeRect(px - 15, py - 20, 30, 40);
                        ctx.font = '7px IBM Plex Mono';
                        ctx.fillStyle = isLockdown ? '#f43f5e' : '#f59e0b';
                        ctx.textAlign = 'center';
                        ctx.fillText(`P${p + 1}`, px, py - 22);
                    }
                }
            }

            // ═══ HUD overlay (always drawn, over webcam or simulated) ═══

            // Scan line
            const y = (_scanLine / 100) * h;
            ctx.strokeStyle = isLockdown ? 'rgba(244,63,94,0.5)' : 'rgba(59,130,246,0.4)';
            ctx.lineWidth = 2;
            ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(w, y); ctx.stroke();

            // Interlacing
            ctx.strokeStyle = 'rgba(59,130,246,0.06)';
            ctx.lineWidth = 1;
            for (let i = 0; i < h; i += 3) {
                ctx.beginPath(); ctx.moveTo(0, i); ctx.lineTo(w, i); ctx.stroke();
            }

            // Corner brackets
            const bs = 20;
            ctx.strokeStyle = isLockdown ? '#f43f5e' : '#3b82f6';
            ctx.lineWidth = 2.5;
            ctx.beginPath(); ctx.moveTo(0, bs); ctx.lineTo(0, 0); ctx.lineTo(bs, 0); ctx.stroke();
            ctx.beginPath(); ctx.moveTo(w - bs, 0); ctx.lineTo(w, 0); ctx.lineTo(w, bs); ctx.stroke();
            ctx.beginPath(); ctx.moveTo(0, h - bs); ctx.lineTo(0, h); ctx.lineTo(bs, h); ctx.stroke();
            ctx.beginPath(); ctx.moveTo(w - bs, h); ctx.lineTo(w, h); ctx.lineTo(w, h - bs); ctx.stroke();

            // HUD text
            ctx.font = 'bold 9px IBM Plex Mono';
            ctx.fillStyle = isLockdown ? '#f43f5e' : '#3b82f6';
            ctx.textAlign = 'left';
            ctx.fillText('AEGIS-X // VLM FEED', 5, 12);
            ctx.font = '8px IBM Plex Mono';
            ctx.fillStyle = 'rgba(100,150,255,0.8)';
            ctx.fillText(new Date().toLocaleTimeString(), w - 80, 12);
            ctx.font = '7px IBM Plex Mono';
            ctx.fillStyle = 'rgba(100,116,139,0.7)';
            ctx.fillText(`GATE-01 | ${webcamActive ? 'LIVE' : 'SIM'} | ${_fps} FPS | ${w}x${h}`, 5, h - 8);
            ctx.fillText(`PERSONS: ${personsDetected} | VLM: ${vlmStatus} | STATE: ${currentState}`, 5, h - 20);

            // Lockdown overlay
            if (isLockdown) {
                ctx.fillStyle = 'rgba(244,63,94,0.18)';
                ctx.fillRect(0, 0, w, h);
                ctx.font = 'bold 14px IBM Plex Mono';
                ctx.fillStyle = '#f43f5e';
                ctx.textAlign = 'center';
                ctx.fillText('LOCKDOWN ACTIVE', w / 2, h / 2 - 8);
                ctx.font = '9px IBM Plex Mono';
                ctx.fillText('Physical gates sealed', w / 2, h / 2 + 10);
                ctx.textAlign = 'left';
            }

            // Correlation pulse
            if (isCorrelating) {
                ctx.fillStyle = 'rgba(245,158,11,0.1)';
                ctx.fillRect(0, 0, w, h);
                for (let i = 0; i < 3; i++) {
                    ctx.strokeStyle = `rgba(245, 158, 11, ${0.3 - i * 0.08})`;
                    ctx.lineWidth = 1;
                    const pulseSize = 30 + (i * 15) + Math.sin(_simFrame * 0.05) * 10;
                    ctx.beginPath();
                    ctx.arc(w / 2, h / 2, pulseSize, 0, Math.PI * 2);
                    ctx.stroke();
                }
            }
        }

        rafRef.current = requestAnimationFrame(draw);
        return () => { if (rafRef.current) cancelAnimationFrame(rafRef.current); };
    }, [webcamActive, isLockdown, isCorrelating, personsDetected, currentState, vlmStatus]);

    // Track real detection history for the STATS timeline (every 10 seconds)
    useEffect(() => {
        const interval = setInterval(() => {
            setDetectionHistory(prev => {
                const entry = {
                    t: Date.now(),
                    persons: physical.personsDetected || 0,
                    vehicles: vehiclesDetected,
                    anomalies: (physical.anomalies?.length || 0),
                    threats: (realThreats?.filter(t => t.severity === 'CRITICAL' || t.severity === 'HIGH').length || 0)
                };
                return [...prev.slice(-23), entry];
            });
        }, 10000);
        return () => clearInterval(interval);
    }, [physical.personsDetected, vehiclesDetected, physical.anomalies, realThreats]);

    // Capture and send webcam frame to VLM Backend every 5 seconds
    useEffect(() => {
        if (!webcamActive || !sendMessage) return;

        const interval = setInterval(() => {
            const video = videoRef.current;
            if (video && video.readyState >= 2 && video.videoWidth > 0) {
                const canvas = document.createElement('canvas');
                canvas.width = 640;
                canvas.height = 480;
                const ctx = canvas.getContext('2d');
                ctx.drawImage(video, 0, 0, canvas.width, canvas.height);
                const base64Image = canvas.toDataURL('image/jpeg', 0.7);
                sendMessage('VLM_FRAME', { image: base64Image });
                setVlmProcessing(true);
                setTimeout(() => setVlmProcessing(false), 800);
            }
        }, 5000);

        return () => clearInterval(interval);
    }, [webcamActive, sendMessage]);



    // CameraVideoElement — renders a video element for a camera in the grid
    function CameraVideoElement({ cam, index, isMain, onClick }) {
        const vidRef = useRef(null);
        useEffect(() => {
            if (vidRef.current && cam.stream) {
                vidRef.current.srcObject = cam.stream;
                vidRef.current.play().catch(() => { });
            }
        }, [cam.stream]);

        return (
            <div
                onClick={onClick}
                style={{
                    position: 'relative', cursor: 'pointer', background: '#000',
                    border: isMain ? '2px solid #3b82f6' : '1px solid var(--border)',
                    borderRadius: '3px', overflow: 'hidden', minHeight: isMain ? undefined : '80px'
                }}
            >
                <video ref={vidRef} autoPlay playsInline muted style={{
                    width: '100%', height: '100%', objectFit: 'cover', opacity: 0.8,
                    filter: isLockdown ? 'hue-rotate(340deg) saturate(1.5)' : 'hue-rotate(200deg) saturate(0.5) brightness(0.9)'
                }} />
                <div style={{
                    position: 'absolute', bottom: 2, left: 4, fontSize: '7px', color: '#3b82f6',
                    background: 'rgba(0,0,0,0.7)', padding: '1px 4px', borderRadius: '2px'
                }}>
                    CAM-{String(index + 1).padStart(2, '0')} | {cam.label?.substring(0, 20) || 'Camera'}
                </div>
                <div style={{
                    position: 'absolute', top: 2, right: 4, fontSize: '7px', fontWeight: 600,
                    color: cam.active ? '#10b981' : '#f43f5e'
                }}>
                    {cam.active ? '● LIVE' : '● OFF'}
                </div>
                {!isMain && (
                    <button onClick={(e) => { e.stopPropagation(); removeCamera(cam.id); }}
                        style={{
                            position: 'absolute', top: 2, left: 2, background: 'rgba(244,63,94,0.7)',
                            border: 'none', color: '#fff', fontSize: '8px', cursor: 'pointer',
                            padding: '1px 4px', borderRadius: '2px', lineHeight: 1
                        }}>✕</button>
                )}
            </div>
        );
    }

    // Add Camera Modal
    function AddCameraModal() {
        const availableToAdd = cameras.filter(c =>
            !activeCameras.some(ac => ac.deviceId === c.deviceId)
        );

        return (
            <div style={{
                position: 'absolute', top: 0, left: 0, right: 0, bottom: 0, zIndex: 50,
                background: 'rgba(0,0,0,0.85)', display: 'flex', flexDirection: 'column',
                alignItems: 'center', justifyContent: 'center', padding: '16px'
            }}>
                <div style={{
                    background: 'var(--bg-panel)', border: '1px solid var(--border)',
                    borderRadius: '6px', padding: '16px', width: '100%', maxWidth: '300px'
                }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '12px' }}>
                        <span style={{ color: '#3b82f6', fontWeight: 600, fontSize: '11px' }}>📹 ADD CAMERA</span>
                        <button onClick={() => setShowAddCamera(false)} style={{
                            background: 'none', border: 'none', color: 'var(--dim)', cursor: 'pointer', fontSize: '14px'
                        }}>✕</button>
                    </div>
                    {availableToAdd.length > 0 ? (
                        <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
                            {availableToAdd.map((cam, i) => (
                                <button key={cam.deviceId} onClick={() => addCamera(cam.deviceId, cam.label)}
                                    style={{
                                        display: 'flex', alignItems: 'center', gap: '8px', padding: '8px',
                                        background: 'rgba(59,130,246,0.08)', border: '1px solid var(--border)',
                                        borderRadius: '4px', cursor: 'pointer', color: 'var(--text)',
                                        fontSize: '9px', fontFamily: 'inherit', textAlign: 'left'
                                    }}>
                                    <span style={{ fontSize: '16px' }}>📷</span>
                                    <div>
                                        <div style={{ fontWeight: 600 }}>{cam.label || `Camera ${i + 1}`}</div>
                                        <div style={{ color: 'var(--dim)', fontSize: '8px' }}>{cam.deviceId.substring(0, 20)}...</div>
                                    </div>
                                </button>
                            ))}
                        </div>
                    ) : (
                        <div style={{ color: 'var(--dim)', fontSize: '9px', textAlign: 'center', padding: '12px' }}>
                            {cameras.length === 0 ? '⚠ No cameras detected on this device' : '✓ All available cameras are already active'}
                        </div>
                    )}
                    <button onClick={async () => { await enumerateCameras(); }} style={{
                        marginTop: '8px', width: '100%', padding: '6px', background: 'rgba(59,130,246,0.15)',
                        border: '1px solid rgba(59,130,246,0.3)', borderRadius: '3px', cursor: 'pointer',
                        color: '#3b82f6', fontSize: '9px', fontFamily: 'inherit'
                    }}>🔄 Refresh Devices</button>
                </div>
            </div>
        );
    }

    const panelContent = (
        <>
            {/* Tab Navigation */}
            <div style={{ display: 'flex', borderBottom: '1px solid var(--border)', background: 'var(--bg-panel)', fontSize: '8px' }}>
                {['feed', 'zones', 'analysis', 'stats'].map(tab => (
                    <button key={tab}
                        onClick={() => setActiveTab(tab)}
                        style={{
                            flex: 1, padding: '4px', border: 'none',
                            background: activeTab === tab ? 'var(--bg-deep)' : 'transparent',
                            color: activeTab === tab ? '#3b82f6' : 'var(--dim)',
                            cursor: 'pointer',
                            borderBottom: activeTab === tab ? '2px solid #3b82f6' : 'none',
                            fontFamily: 'inherit',
                            fontWeight: activeTab === tab ? 600 : 400
                        }}
                    >
                        {tab === 'feed' ? '📹 VIDEO' : tab === 'zones' ? '🗺️ ZONES' : tab === 'analysis' ? '🔬 ANALYZE' : '📊 STATS'}
                    </button>
                ))}
            </div>

            <div className="panel-body" style={{ padding: 0, position: 'relative', background: '#000', display: 'flex', flexDirection: 'column', height: '100%' }}>
                {/* TAB: VIDEO FEED */}
                {activeTab === 'feed' && (
                    <div style={{ display: 'flex', flexDirection: 'column', height: '100%', position: 'relative' }}>
                        {/* Main Video + Canvas overlay */}
                        <div style={{ position: 'relative', flex: 1, minHeight: isExpanded ? '400px' : '200px', overflow: 'hidden' }}>
                            <video
                                ref={videoRef}
                                autoPlay playsInline muted
                                style={{
                                    width: '100%', height: '100%', objectFit: 'cover',
                                    opacity: webcamActive ? 0.75 : 0,
                                    position: 'absolute', top: 0, left: 0,
                                    filter: isLockdown ? 'hue-rotate(340deg) saturate(1.5)' : 'hue-rotate(200deg) saturate(0.5) brightness(0.9)'
                                }}
                            />
                            <canvas ref={canvasRef} width={isExpanded ? 640 : 320} height={isExpanded ? 400 : 200} style={{ position: webcamActive ? 'absolute' : 'relative', top: 0, left: 0, width: '100%', height: webcamActive ? '100%' : 'auto', pointerEvents: 'none' }} />
                            {!webcamActive && camError && (
                                <div style={{ position: 'absolute', bottom: 8, left: 8, right: 8, padding: '4px 6px', background: 'rgba(244,63,94,0.15)', border: '1px solid rgba(244,63,94,0.3)', borderRadius: '3px', fontSize: '8px', color: '#f43f5e', textAlign: 'center' }}>
                                    ⚠ {camError}
                                </div>
                            )}
                        </div>

                        {/* Camera Grid — show all active cameras as thumbnails */}
                        {activeCameras.length > 0 && (
                            <div style={{
                                display: 'grid',
                                gridTemplateColumns: `repeat(${Math.min(activeCameras.length + 1, isExpanded ? 5 : 4)}, 1fr)`,
                                gap: '3px', padding: '4px', borderTop: '1px solid var(--border)',
                                background: 'rgba(0,0,0,0.9)'
                            }}>
                                {activeCameras.map((cam, i) => (
                                    <CameraVideoElement key={cam.id} cam={cam} index={i}
                                        isMain={i === selectedCameraIdx}
                                        onClick={() => {
                                            setSelectedCameraIdx(i);
                                            // Switch main feed to this camera
                                            if (videoRef.current && cam.stream) {
                                                videoRef.current.srcObject = cam.stream;
                                                videoRef.current.play().catch(() => { });
                                            }
                                        }}
                                    />
                                ))}
                                {/* Add Camera Button */}
                                <div
                                    onClick={() => { enumerateCameras(); setShowAddCamera(true); }}
                                    style={{
                                        display: 'flex', alignItems: 'center', justifyContent: 'center',
                                        border: '1px dashed rgba(59,130,246,0.4)', borderRadius: '3px',
                                        cursor: 'pointer', minHeight: '50px', background: 'rgba(59,130,246,0.05)',
                                        color: '#3b82f6', fontSize: '9px', flexDirection: 'column', gap: '2px'
                                    }}
                                >
                                    <span style={{ fontSize: '16px' }}>+</span>
                                    <span>ADD CAM</span>
                                </div>
                            </div>
                        )}

                        {/* VLM Analysis Summary */}
                        <div style={{ padding: '6px', borderTop: '1px solid var(--border)', fontSize: '9px', background: 'rgba(0,0,0,0.8)' }}>
                            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: '6px', marginBottom: '4px' }}>
                                <div style={{ textAlign: 'center', padding: '3px', border: '1px solid var(--border)', borderRadius: '2px' }}>
                                    <div style={{ color: 'var(--dim)', fontSize: '7px' }}>PERSONS</div>
                                    <div style={{ color: personsDetected > 0 ? '#f59e0b' : '#10b981', fontWeight: 600, fontSize: '11px' }}>{personsDetected}</div>
                                </div>
                                <div style={{ textAlign: 'center', padding: '3px', border: '1px solid var(--border)', borderRadius: '2px' }}>
                                    <div style={{ color: 'var(--dim)', fontSize: '7px' }}>VEHICLES</div>
                                    <div style={{ color: vehiclesDetected > 0 ? '#3b82f6' : '#10b981', fontWeight: 600, fontSize: '11px' }}>{vehiclesDetected}</div>
                                </div>
                                <div style={{ textAlign: 'center', padding: '3px', border: '1px solid var(--border)', borderRadius: '2px' }}>
                                    <div style={{ color: 'var(--dim)', fontSize: '7px' }}>CAMERAS</div>
                                    <div style={{ color: '#10b981', fontWeight: 600, fontSize: '11px' }}>{activeCameras.filter(c => c.active).length}/{activeCameras.length || cameras.length || 0}</div>
                                </div>
                                <div style={{ textAlign: 'center', padding: '3px', border: '1px solid var(--border)', borderRadius: '2px', overflow: 'hidden' }}>
                                    <div style={{ color: 'var(--dim)', fontSize: '7px' }}>STATE</div>
                                    <div style={{ color: isLockdown ? '#f43f5e' : isCorrelating ? '#f59e0b' : '#3b82f6', fontWeight: 600, fontSize: '10px' }}>{currentState}</div>
                                </div>
                            </div>
                            {anomalies.length > 0 && (
                                <div style={{ color: '#f43f5e', fontSize: '8px' }}>
                                    ⚠️ {anomalies.length} anomalies detected
                                </div>
                            )}
                        </div>

                        {/* Add Camera Modal */}
                        {showAddCamera && <AddCameraModal />}
                    </div>
                )}

                {/* TAB: ZONE STATUS */}
                {activeTab === 'zones' && (
                    <div style={{ padding: '6px', overflow: 'auto', flex: 1 }}>
                        <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '9px' }}>
                            <thead>
                                <tr style={{ color: 'var(--dim)', letterSpacing: '1px', borderBottom: '1px solid var(--border)' }}>
                                    <th style={{ textAlign: 'left', padding: '3px 0' }}>ZONE</th>
                                    <th style={{ textAlign: 'center', padding: '3px 0' }}>STATUS</th>
                                    <th style={{ textAlign: 'right', padding: '3px 0' }}>ACCESS</th>
                                </tr>
                            </thead>
                            <tbody>
                                {zones.map((z, i) => (
                                    <tr key={i} style={{ borderBottom: '1px solid rgba(59,130,246,0.1)' }}>
                                        <td style={{ padding: '3px 0', color: 'var(--text)' }}>{z.name}</td>
                                        <td style={{ textAlign: 'center', padding: '3px 0' }}>
                                            <span style={{
                                                color: z.status === 'LOCKED' ? '#f43f5e' : z.status === 'MONITORED' ? '#f59e0b' : '#10b981',
                                                fontWeight: 600
                                            }}>
                                                {z.status === 'LOCKED' ? '🔒' : z.status === 'MONITORED' ? '⚠' : '✓'} {z.status}
                                            </span>
                                        </td>
                                        <td style={{ textAlign: 'right', color: z.access === 'RESTRICTED' ? '#f59e0b' : '#10b981', fontSize: '8px' }}>
                                            {z.access === 'RESTRICTED' ? '🚫' : '✓'} {z.access}
                                        </td>
                                    </tr>
                                ))}
                            </tbody>
                        </table>
                    </div>
                )}

                {/* TAB: DEEP ANALYSIS */}
                {activeTab === 'analysis' && (
                    <div style={{ padding: '6px', overflow: 'auto', flex: 1 }}>

                        {/* Composite Threat Score */}
                        {threatAssessment && (
                            <div style={{ marginBottom: '8px', paddingBottom: '8px', borderBottom: '1px solid var(--border)' }}>
                                <div style={{ color: 'var(--dim)', fontSize: '8px', fontWeight: 600, marginBottom: '4px' }}>
                                    🎯 THREAT ASSESSMENT
                                </div>
                                <div style={{ display: 'flex', alignItems: 'center', gap: '8px', marginBottom: '6px' }}>
                                    <div style={{
                                        width: '44px', height: '44px', borderRadius: '50%', display: 'flex',
                                        alignItems: 'center', justifyContent: 'center', fontWeight: 800, fontSize: '13px',
                                        border: `2px solid ${threatAssessment.level === 'CRITICAL' ? '#f43f5e' : threatAssessment.level === 'HIGH' ? '#f59e0b' : threatAssessment.level === 'ELEVATED' ? '#eab308' : '#10b981'}`,
                                        color: threatAssessment.level === 'CRITICAL' ? '#f43f5e' : threatAssessment.level === 'HIGH' ? '#f59e0b' : threatAssessment.level === 'ELEVATED' ? '#eab308' : '#10b981',
                                        background: threatAssessment.level === 'CRITICAL' ? 'rgba(244,63,94,0.1)' : threatAssessment.level === 'HIGH' ? 'rgba(245,158,11,0.1)' : 'rgba(16,185,129,0.1)'
                                    }}>
                                        {threatAssessment.score}
                                    </div>
                                    <div>
                                        <div style={{ fontSize: '10px', fontWeight: 700, color: threatAssessment.level === 'CRITICAL' ? '#f43f5e' : threatAssessment.level === 'HIGH' ? '#f59e0b' : '#10b981' }}>
                                            {threatAssessment.level}
                                        </div>
                                        <div style={{ fontSize: '7px', color: 'var(--dim)' }}>
                                            {threatAssessment.totalFindings} findings | {threatAssessment.mitreCoverage} MITRE techniques
                                        </div>
                                        <div style={{ fontSize: '7px', color: 'var(--dim)', display: 'flex', gap: '6px' }}>
                                            <span style={{ color: '#f43f5e' }}>C:{threatAssessment.criticalCount}</span>
                                            <span style={{ color: '#f59e0b' }}>H:{threatAssessment.highCount}</span>
                                            <span style={{ color: '#3b82f6' }}>M:{threatAssessment.mediumCount}</span>
                                            <span style={{ color: '#64748b' }}>L:{threatAssessment.lowCount}</span>
                                        </div>
                                    </div>
                                </div>

                                {/* Kill Chain Stages */}
                                {threatAssessment.killChain?.length > 0 && (
                                    <div style={{ marginBottom: '4px' }}>
                                        <div style={{ color: 'var(--dim)', fontSize: '7px', marginBottom: '3px' }}>KILL CHAIN COVERAGE</div>
                                        <div style={{ display: 'flex', flexWrap: 'wrap', gap: '3px' }}>
                                            {['RECONNAISSANCE', 'WEAPONIZATION', 'EXPLOITATION', 'INSTALLATION', 'C2', 'LATERAL MOVEMENT', 'EXFILTRATION', 'IMPACT'].map(stage => {
                                                const active = threatAssessment.killChain.includes(stage);
                                                return (
                                                    <span key={stage} style={{
                                                        padding: '1px 4px', borderRadius: '2px', fontSize: '6px', fontWeight: 600,
                                                        background: active ? 'rgba(244,63,94,0.2)' : 'rgba(100,116,139,0.1)',
                                                        color: active ? '#f43f5e' : 'rgba(100,116,139,0.4)',
                                                        border: `1px solid ${active ? 'rgba(244,63,94,0.4)' : 'rgba(100,116,139,0.15)'}`
                                                    }}>
                                                        {active ? '■' : '□'} {stage}
                                                    </span>
                                                );
                                            })}
                                        </div>
                                    </div>
                                )}

                                {/* Category Breakdown */}
                                {threatAssessment.categoryBreakdown && Object.keys(threatAssessment.categoryBreakdown).length > 0 && (
                                    <div>
                                        <div style={{ color: 'var(--dim)', fontSize: '7px', marginBottom: '3px', marginTop: '4px' }}>ATTACK CATEGORY BREAKDOWN</div>
                                        <div style={{ display: 'flex', flexDirection: 'column', gap: '2px' }}>
                                            {Object.entries(threatAssessment.categoryBreakdown)
                                                .sort((a, b) => b[1] - a[1])
                                                .slice(0, 6)
                                                .map(([cat, score]) => {
                                                    const pct = Math.min(100, Math.round(score / Math.max(...Object.values(threatAssessment.categoryBreakdown)) * 100));
                                                    return (
                                                        <div key={cat} style={{ display: 'flex', alignItems: 'center', gap: '4px', fontSize: '7px' }}>
                                                            <span style={{ width: '80px', color: 'var(--dim)', textOverflow: 'ellipsis', overflow: 'hidden', whiteSpace: 'nowrap' }}>
                                                                {cat.replace(/_/g, ' ')}
                                                            </span>
                                                            <div style={{ flex: 1, height: '4px', background: 'rgba(100,116,139,0.15)', borderRadius: '2px' }}>
                                                                <div style={{ height: '100%', width: `${pct}%`, background: pct > 70 ? '#f43f5e' : pct > 40 ? '#f59e0b' : '#3b82f6', borderRadius: '2px' }} />
                                                            </div>
                                                            <span style={{ color: 'var(--dim)', width: '20px', textAlign: 'right' }}>{Math.round(score)}</span>
                                                        </div>
                                                    );
                                                })}
                                        </div>
                                    </div>
                                )}
                            </div>
                        )}

                        {/* Real System Threats from realTimeAnalyzer */}
                        <div style={{ marginBottom: '8px', paddingBottom: '8px', borderBottom: '1px solid var(--border)' }}>
                            <div style={{ color: 'var(--dim)', fontSize: '8px', fontWeight: 600, marginBottom: '4px' }}>
                                🔍 LIVE SYSTEM THREATS ({realThreats.length})
                            </div>
                            {realThreats.length > 0 ? (
                                <div style={{ fontSize: '8px', maxHeight: '130px', overflowY: 'auto' }}>
                                    {realThreats.slice(0, 10).map((t, i) => (
                                        <div key={i} style={{ padding: '3px 4px', marginBottom: '2px', background: t.severity === 'CRITICAL' ? 'rgba(244,63,94,0.1)' : t.severity === 'HIGH' ? 'rgba(245,158,11,0.1)' : 'rgba(59,130,246,0.07)', borderLeft: `2px solid ${t.severity === 'CRITICAL' ? '#f43f5e' : t.severity === 'HIGH' ? '#f59e0b' : '#3b82f6'}` }}>
                                            <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                                                <span style={{ color: t.severity === 'CRITICAL' ? '#f43f5e' : t.severity === 'HIGH' ? '#f59e0b' : '#3b82f6', fontWeight: 700, fontSize: '7px' }}>
                                                    {t.severity}
                                                </span>
                                                <div style={{ display: 'flex', gap: '4px' }}>
                                                    {t.mitre && <span style={{ color: 'rgba(139,92,246,0.7)', fontSize: '6px', fontWeight: 600 }}>{t.mitre}</span>}
                                                    <span style={{ color: 'var(--dim)', fontSize: '7px' }}>{t.category}</span>
                                                </div>
                                            </div>
                                            <div style={{ color: 'var(--text)', fontSize: '7px', marginTop: '1px' }}>{t.description}</div>
                                            {t.process && <div style={{ color: 'var(--dim)', fontSize: '7px' }}>PID: {t.pid} — {t.process}</div>}
                                        </div>
                                    ))}
                                </div>
                            ) : (
                                <div style={{ color: '#10b981', fontSize: '8px' }}>✓ No active system threats detected</div>
                            )}
                        </div>

                        {/* VLM Camera Anomalies */}
                        <div style={{ marginBottom: '8px', paddingBottom: '8px', borderBottom: '1px solid var(--border)' }}>
                            <div style={{ color: 'var(--dim)', fontSize: '8px', fontWeight: 600, marginBottom: '4px' }}>VLM CAMERA ANALYSIS</div>
                            {anomalies.length > 0 ? (
                                <div style={{ fontSize: '8px' }}>
                                    {anomalies.map((anom, i) => (
                                        <div key={i} style={{ padding: '2px', marginBottom: '2px', background: 'rgba(244,63,94,0.1)', borderLeft: '2px solid #f43f5e', paddingLeft: '4px' }}>
                                            <div style={{ color: '#f43f5e', fontWeight: 600 }}>{anom.type}</div>
                                            <div style={{ color: 'var(--text)', fontSize: '7px' }}>{anom.message}</div>
                                            <div style={{ color: 'var(--dim)', fontSize: '7px' }}>
                                                Zone: {anom.zone} | Conf: {anom.confidence}%
                                            </div>
                                        </div>
                                    ))}
                                </div>
                            ) : (
                                <div style={{ color: '#10b981', fontSize: '8px' }}>✓ Camera feed clear</div>
                            )}
                        </div>

                        {/* CTI Correlation Log */}
                        <div style={{ marginBottom: '8px', paddingBottom: '8px', borderBottom: '1px solid var(--border)' }}>
                            <div style={{ color: 'var(--dim)', fontSize: '8px', fontWeight: 600, marginBottom: '4px' }}>CTI CORRELATIONS ({correlationLog.length})</div>
                            {correlationLog.length > 0 ? (
                                <div style={{ fontSize: '8px', maxHeight: '100px', overflowY: 'auto' }}>
                                    {correlationLog.slice(-5).reverse().map((corr, i) => (
                                        <div key={i} style={{ padding: '2px', marginBottom: '2px', background: 'rgba(245,158,11,0.1)', borderLeft: '2px solid #f59e0b', paddingLeft: '4px' }}>
                                            <div style={{ color: corr.severity === 'CRITICAL' ? '#f43f5e' : '#f59e0b', fontWeight: 600, fontSize: '7px' }}>
                                                {corr.severity} — {corr.source}
                                            </div>
                                            <div style={{ color: 'var(--text)', fontSize: '7px' }}>{corr.message}</div>
                                            <div style={{ color: 'var(--dim)', fontSize: '7px' }}>
                                                {new Date(corr.timestamp).toLocaleTimeString()}
                                            </div>
                                        </div>
                                    ))}
                                </div>
                            ) : (
                                <div style={{ color: 'var(--dim)', fontSize: '8px' }}>No CTI correlations yet</div>
                            )}
                        </div>

                        {/* Camera System Status */}
                        <div>
                            <div style={{ color: 'var(--dim)', fontSize: '8px', fontWeight: 600, marginBottom: '4px' }}>CAMERA SYSTEM</div>
                            <div style={{ fontSize: '8px', display: 'grid', gridTemplateColumns: '1fr 1fr 1fr', gap: '4px' }}>
                                <div style={{ padding: '3px', border: '1px solid var(--border)', borderRadius: '2px' }}>
                                    <div style={{ color: 'var(--dim)', fontSize: '7px' }}>CAMERAS</div>
                                    <div style={{ color: '#10b981', fontWeight: 600 }}>{activeCameras.filter(c => c.active).length}/{activeCameras.length || cameras.length || 0}</div>
                                </div>
                                <div style={{ padding: '3px', border: '1px solid var(--border)', borderRadius: '2px' }}>
                                    <div style={{ color: 'var(--dim)', fontSize: '7px' }}>VLM MODEL</div>
                                    <div style={{ color: vlmStatus === 'OFFLINE' ? '#f43f5e' : vlmStatus === 'ANALYZING' ? '#f59e0b' : '#10b981', fontWeight: 600, fontSize: '8px' }}>
                                        {vlmStatus === 'OFFLINE' ? '✕ OFFLINE' : vlmStatus === 'IDLE' && !webcamActive ? '— NO FEED' : vlmStatus}
                                    </div>
                                </div>
                                <div style={{ padding: '3px', border: '1px solid var(--border)', borderRadius: '2px' }}>
                                    <div style={{ color: 'var(--dim)', fontSize: '7px' }}>ANALYSIS</div>
                                    <div style={{ color: 'var(--text)', fontSize: '7px' }}>
                                        {vlmProcessingTime || (webcamActive ? 'Measuring…' : 'N/A')}
                                    </div>
                                </div>
                            </div>
                            <div style={{ marginTop: '4px', fontSize: '7px', color: 'var(--dim)' }}>
                                SCAN VECTORS: 14 | SIGNATURES: 50+ | BASELINE: {physical.baselineLocked !== false ? '🔒 LOCKED' : '⏳ LEARNING'}
                            </div>
                        </div>
                    </div>
                )}

                {/* TAB: STATISTICS & GRAPHS */}
                {activeTab === 'stats' && (
                    <div style={{ padding: '6px', overflow: 'auto', flex: 1 }}>

                        {/* Threat Score Gauge */}
                        {threatAssessment && (
                            <div style={{ marginBottom: '10px', padding: '6px', background: threatAssessment.level === 'CRITICAL' ? 'rgba(244,63,94,0.08)' : threatAssessment.level === 'HIGH' ? 'rgba(245,158,11,0.08)' : 'rgba(16,185,129,0.05)', borderRadius: '3px', border: `1px solid ${threatAssessment.level === 'CRITICAL' ? 'rgba(244,63,94,0.3)' : threatAssessment.level === 'HIGH' ? 'rgba(245,158,11,0.3)' : 'var(--border)'}` }}>
                                <div style={{ color: 'var(--dim)', fontSize: '8px', fontWeight: 600, marginBottom: '4px' }}>
                                    🎯 RISK SCORE
                                </div>
                                <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                                    <div style={{ flex: 1, height: '8px', background: 'rgba(100,116,139,0.15)', borderRadius: '4px', overflow: 'hidden' }}>
                                        <div style={{
                                            height: '100%', borderRadius: '4px', transition: 'width 0.5s',
                                            width: `${threatAssessment.score}%`,
                                            background: threatAssessment.score >= 75 ? '#f43f5e' : threatAssessment.score >= 50 ? '#f59e0b' : threatAssessment.score >= 25 ? '#eab308' : '#10b981'
                                        }} />
                                    </div>
                                    <span style={{ fontSize: '11px', fontWeight: 800, color: threatAssessment.level === 'CRITICAL' ? '#f43f5e' : threatAssessment.level === 'HIGH' ? '#f59e0b' : '#10b981', minWidth: '30px', textAlign: 'right' }}>
                                        {threatAssessment.score}/100
                                    </span>
                                </div>
                                <div style={{ fontSize: '7px', color: 'var(--dim)', marginTop: '3px', display: 'flex', justifyContent: 'space-between' }}>
                                    <span>{threatAssessment.totalFindings} findings across {threatAssessment.mitreCoverage} MITRE techniques</span>
                                    <span style={{ fontWeight: 600, color: threatAssessment.level === 'CRITICAL' ? '#f43f5e' : threatAssessment.level === 'HIGH' ? '#f59e0b' : '#10b981' }}>
                                        {threatAssessment.level}
                                    </span>
                                </div>
                            </div>
                        )}

                        {/* Live Detection Timeline (real history) */}
                        <div style={{ marginBottom: '10px', padding: '6px', background: 'rgba(59,130,246,0.05)', borderRadius: '3px', border: '1px solid var(--border)' }}>
                            <div style={{ color: 'var(--dim)', fontSize: '8px', fontWeight: 600, marginBottom: '6px' }}>
                                📈 DETECTION TIMELINE — {detectionHistory.length > 0 ? `${detectionHistory.length} samples` : 'collecting…'}
                            </div>
                            <div style={{ display: 'flex', alignItems: 'flex-end', gap: '2px', height: '40px' }}>
                                {detectionHistory.length > 0 ? detectionHistory.map((entry, i) => {
                                    const val = (entry.anomalies + entry.threats) * 20 + entry.persons * 30;
                                    const pct = Math.min(100, val);
                                    return (
                                        <div key={i} style={{
                                            flex: 1,
                                            height: `${Math.max(5, pct)}%`,
                                            background: pct > 60 ? 'rgba(244,63,94,0.7)' : pct > 30 ? 'rgba(245,158,11,0.6)' : 'rgba(59,130,246,0.5)',
                                            borderRadius: '1px',
                                            minHeight: '2px'
                                        }} title={`P:${entry.persons} V:${entry.vehicles} A:${entry.anomalies} T:${entry.threats}`} />
                                    );
                                }) : Array.from({ length: 8 }, (_, i) => (
                                    <div key={i} style={{ flex: 1, height: '5%', background: 'rgba(59,130,246,0.2)', borderRadius: '1px', minHeight: '2px' }} />
                                ))}
                            </div>
                            {detectionHistory.length === 0 && (
                                <div style={{ color: 'var(--dim)', fontSize: '7px', marginTop: '4px', textAlign: 'center' }}>⏳ Sampling every 10s…</div>
                            )}
                        </div>

                        {/* System Resource Stress (real CPU/Memory) */}
                        <div style={{ marginBottom: '10px', padding: '6px', background: 'rgba(245,158,11,0.05)', borderRadius: '3px', border: '1px solid var(--border)' }}>
                            <div style={{ color: 'var(--dim)', fontSize: '8px', fontWeight: 600, marginBottom: '6px' }}>⚡ SYSTEM RESOURCE STRESS</div>
                            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '4px', fontSize: '8px' }}>
                                <div style={{ padding: '4px', background: 'rgba(0,0,0,0.3)', borderRadius: '2px' }}>
                                    <div style={{ color: 'var(--dim)', fontSize: '7px' }}>CPU LOAD</div>
                                    <div style={{ color: (metrics?.cpu || 0) > 80 ? '#f43f5e' : (metrics?.cpu || 0) > 50 ? '#f59e0b' : '#10b981', fontWeight: 600 }}>
                                        {metrics?.cpu != null ? `${metrics.cpu.toFixed(1)}%` : '—'}
                                    </div>
                                </div>
                                <div style={{ padding: '4px', background: 'rgba(0,0,0,0.3)', borderRadius: '2px' }}>
                                    <div style={{ color: 'var(--dim)', fontSize: '7px' }}>MEMORY</div>
                                    <div style={{ color: (metrics?.memory || 0) > 90 ? '#f43f5e' : (metrics?.memory || 0) > 70 ? '#f59e0b' : '#10b981', fontWeight: 600 }}>
                                        {metrics?.memory != null ? `${metrics.memory.toFixed(1)}%` : '—'}
                                    </div>
                                </div>
                                <div style={{ padding: '4px', background: 'rgba(0,0,0,0.3)', borderRadius: '2px' }}>
                                    <div style={{ color: 'var(--dim)', fontSize: '7px' }}>ACTIVE THREATS</div>
                                    <div style={{ color: realThreats.length > 0 ? '#f43f5e' : '#10b981', fontWeight: 600 }}>{realThreats.length}</div>
                                </div>
                                <div style={{ padding: '4px', background: 'rgba(0,0,0,0.3)', borderRadius: '2px' }}>
                                    <div style={{ color: 'var(--dim)', fontSize: '7px' }}>CRITICAL</div>
                                    <div style={{ color: realThreats.filter(t => t.severity === 'CRITICAL').length > 0 ? '#f43f5e' : '#10b981', fontWeight: 600 }}>
                                        {realThreats.filter(t => t.severity === 'CRITICAL').length}
                                    </div>
                                </div>
                            </div>
                        </div>

                        {/* Detection Metrics (real) */}
                        <div style={{ marginBottom: '10px', padding: '6px', background: 'rgba(16,185,129,0.05)', borderRadius: '3px', border: '1px solid var(--border)' }}>
                            <div style={{ color: 'var(--dim)', fontSize: '8px', fontWeight: 600, marginBottom: '6px' }}>👁️ DETECTION METRICS</div>
                            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '4px', fontSize: '8px' }}>
                                <div style={{ padding: '4px', background: 'rgba(0,0,0,0.3)', borderRadius: '2px' }}>
                                    <div style={{ color: 'var(--dim)', fontSize: '7px' }}>PERSONS</div>
                                    <div style={{ color: personsDetected > 0 ? '#f59e0b' : '#10b981', fontWeight: 600 }}>{personsDetected}</div>
                                </div>
                                <div style={{ padding: '4px', background: 'rgba(0,0,0,0.3)', borderRadius: '2px' }}>
                                    <div style={{ color: 'var(--dim)', fontSize: '7px' }}>VEHICLES</div>
                                    <div style={{ color: vehiclesDetected > 0 ? '#3b82f6' : '#10b981', fontWeight: 600 }}>{vehiclesDetected}</div>
                                </div>
                                <div style={{ padding: '4px', background: 'rgba(0,0,0,0.3)', borderRadius: '2px' }}>
                                    <div style={{ color: 'var(--dim)', fontSize: '7px' }}>AVG CONFIDENCE</div>
                                    <div style={{ color: '#10b981', fontWeight: 600 }}>
                                        {avgConfidenceCalc(anomalies) != null ? `${avgConfidenceCalc(anomalies)}%` : '—'}
                                    </div>
                                </div>
                                <div style={{ padding: '4px', background: 'rgba(0,0,0,0.3)', borderRadius: '2px' }}>
                                    <div style={{ color: 'var(--dim)', fontSize: '7px' }}>ANOMALIES</div>
                                    <div style={{ color: anomalies.length > 0 ? '#f43f5e' : '#10b981', fontWeight: 600 }}>{anomalies.length}</div>
                                </div>
                            </div>
                        </div>

                        {/* VLM Performance (real processing time from backend) */}
                        <div style={{ padding: '6px', background: 'rgba(139,92,246,0.05)', borderRadius: '3px', border: '1px solid var(--border)' }}>
                            <div style={{ color: 'var(--dim)', fontSize: '8px', fontWeight: 600, marginBottom: '6px' }}>⚡ VLM PERFORMANCE</div>
                            <div style={{ fontSize: '8px' }}>
                                <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '4px' }}>
                                    <span style={{ color: 'var(--dim)' }}>Processing Time:</span>
                                    <span style={{ color: '#3b82f6', fontWeight: 600 }}>{vlmProcessingTime || (webcamActive ? 'Measuring…' : 'No feed')}</span>
                                </div>
                                <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '4px' }}>
                                    <span style={{ color: 'var(--dim)' }}>VLM Model:</span>
                                    <span style={{ color: vlmStatus === 'OFFLINE' ? '#f43f5e' : '#10b981', fontWeight: 600 }}>
                                        {vlmStatus === 'OFFLINE' ? '✕ OFFLINE' : 'LLaVA 7B'}
                                    </span>
                                </div>
                                <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '4px' }}>
                                    <span style={{ color: 'var(--dim)' }}>Status:</span>
                                    <span style={{ color: vlmStatus === 'ALERT' ? '#f43f5e' : vlmStatus === 'ANALYZING' ? '#f59e0b' : vlmStatus === 'OFFLINE' ? '#f43f5e' : '#10b981', fontWeight: 600 }}>
                                        {vlmStatus || 'IDLE'}
                                    </span>
                                </div>
                                <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '4px' }}>
                                    <span style={{ color: 'var(--dim)' }}>Analysis Vectors:</span>
                                    <span style={{ color: '#8b5cf6', fontWeight: 600 }}>14</span>
                                </div>
                                <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '7px', color: 'var(--dim)', marginTop: '4px' }}>
                                    <span>Feed: {webcamActive ? '📹 LIVE CAM' : '📡 NO FEED'}</span>
                                    <span>FPS: {fpsRef.current}</span>
                                </div>
                            </div>
                        </div>
                    </div>
                )}
            </div>
        </>
    );

    // Expanded overlay
    if (isExpanded) {
        return (
            <>
                {/* Backdrop */}
                <div style={{
                    position: 'fixed', top: 0, left: 0, right: 0, bottom: 0,
                    background: 'rgba(0,0,0,0.85)', zIndex: 9998
                }} onClick={() => setIsExpanded(false)} />

                {/* Expanded Panel */}
                <div style={{
                    position: 'fixed', top: '2%', left: '2%', right: '2%', bottom: '2%',
                    zIndex: 9999, display: 'flex', flexDirection: 'column',
                    background: 'var(--bg-panel)', border: '2px solid #3b82f6',
                    borderRadius: '8px', overflow: 'hidden', boxShadow: '0 0 60px rgba(59,130,246,0.3)'
                }}>
                    <div className="panel-header" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                        <span className="panel-label">
                            <span className="icon">👁️</span>
                            AEGIS-X // <span className="accent" style={{ color: isLockdown ? '#f43f5e' : isCorrelating ? '#f59e0b' : '#8b5cf6' }}>VLM FEED</span>
                            <span style={{ marginLeft: '8px', fontSize: '8px', color: 'var(--dim)' }}>[ EXPANDED ]</span>
                        </span>
                        <div style={{ display: 'flex', gap: '6px', alignItems: 'center' }}>
                            <span className={`badge ${isLockdown ? 'badge-critical' : isCorrelating ? 'badge-warning' : 'badge-success'}`}>
                                {isLockdown ? '🔒 LOCKDOWN' : isCorrelating ? `⚠️ ${currentState}` : webcamActive ? '📹 LIVE CAM' : '📡 SIMULATED'}
                            </span>
                            <button onClick={() => setIsExpanded(false)} style={{
                                background: 'rgba(244,63,94,0.2)', border: '1px solid rgba(244,63,94,0.4)',
                                color: '#f43f5e', cursor: 'pointer', padding: '3px 8px', borderRadius: '3px',
                                fontSize: '10px', fontFamily: 'inherit', fontWeight: 600
                            }}>✕ CLOSE</button>
                        </div>
                    </div>
                    {panelContent}

                    {isLockdown && (
                        <div style={{ position: 'absolute', top: 0, left: 0, right: 0, bottom: 0, background: 'rgba(244,63,94,0.15)', pointerEvents: 'none', display: 'flex', alignItems: 'center', justifyContent: 'center', fontSize: '20px', fontWeight: 'bold', color: '#f43f5e', zIndex: 10 }}>
                            🔒 LOCKDOWN ACTIVE
                        </div>
                    )}
                </div>
            </>
        );
    }

    // Normal inline panel
    return (
        <div className={`panel panel-aegiseye ${isLockdown ? 'lockdown' : ''} ${isCorrelating ? 'correlating' : ''}`}>
            <div className="panel-header" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <span className="panel-label">
                    <span className="icon">👁️</span>
                    AEGIS-X // <span className="accent" style={{ color: isLockdown ? '#f43f5e' : isCorrelating ? '#f59e0b' : '#8b5cf6' }}>VLM FEED</span>
                </span>
                <div style={{ display: 'flex', gap: '4px', alignItems: 'center' }}>
                    <span className={`badge ${isLockdown ? 'badge-critical' : isCorrelating ? 'badge-warning' : 'badge-success'}`}>
                        <span className={`pulse-dot ${isLockdown ? 'red' : isCorrelating ? 'yellow' : 'green'}`} style={{ width: '4px', height: '4px', marginRight: '4px' }}></span>
                        {isLockdown ? '🔒 LOCKDOWN' : isCorrelating ? `⚠️ ${currentState}` : vlmProcessing ? '⏳ VLM PROCESSING' : webcamActive ? '📹 LIVE CAM' : '📡 SIMULATED'}
                    </span>
                    <button onClick={() => setIsExpanded(true)} title="Expand VLM Feed" style={{
                        background: 'rgba(59,130,246,0.15)', border: '1px solid rgba(59,130,246,0.3)',
                        color: '#3b82f6', cursor: 'pointer', padding: '2px 6px', borderRadius: '3px',
                        fontSize: '10px', fontFamily: 'inherit', lineHeight: 1
                    }}>⛶</button>
                </div>
            </div>

            {panelContent}

            {isLockdown && (
                <div style={{ position: 'absolute', top: 0, left: 0, right: 0, bottom: 0, background: 'rgba(244,63,94,0.15)', pointerEvents: 'none', display: 'flex', alignItems: 'center', justifyContent: 'center', fontSize: '14px', fontWeight: 'bold', color: '#f43f5e', zIndex: 10 }}>
                    🔒 LOCKDOWN ACTIVE
                </div>
            )}
        </div>
    );
}
