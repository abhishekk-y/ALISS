import { useRef, useEffect, useMemo, useState } from 'react';

export default function NetworkTopologyMap({ data }) {
    const canvasRef = useRef(null);
    const containerRef = useRef(null);
    const [hoveredNode, setHoveredNode] = useState(null);
    const [frame, setFrame] = useState(0);
    const [canvasSize, setCanvasSize] = useState({ width: 600, height: 600 });
    const nodesRef = useRef([]);
    const devices = data?.devices || [];

    // Build topology from real netstat data — REAL-TIME UPDATES
    const topology = useMemo(() => {
        const localIP = '127.0.0.1';
        const foreignMap = {};
        const portMap = {};

        for (const d of devices) {
            const fip = d.ip || d.foreign?.split(':')[0] || '?';
            if (fip === '0.0.0.0' || fip === '*' || fip === '[::]') continue;

            if (!foreignMap[fip]) foreignMap[fip] = { ip: fip, conns: 0, states: {}, ports: new Set(), proto: new Set() };
            foreignMap[fip].conns++;
            foreignMap[fip].states[d.state] = (foreignMap[fip].states[d.state] || 0) + 1;
            foreignMap[fip].proto.add(d.proto);

            const fPort = parseInt(d.foreign?.split(':').pop());
            if (!isNaN(fPort)) foreignMap[fip].ports.add(fPort);

            const lPort = parseInt(d.local?.split(':').pop());
            if (!isNaN(lPort)) {
                if (!portMap[lPort]) portMap[lPort] = 0;
                portMap[lPort]++;
            }
        }

        const nodes = Object.values(foreignMap)
            .sort((a, b) => b.conns - a.conns)
            .slice(0, 25);

        // Force reset position layout when data changes significantly
        nodesRef.current = [];

        return { localIP, nodes, portMap };
    }, [devices.length]);

    // Handle responsive sizing
    useEffect(() => {
        const handleResize = () => {
            if (containerRef.current) {
                const rect = containerRef.current.getBoundingClientRect();
                const size = Math.min(rect.width, 600);
                setCanvasSize({ width: size, height: size });
            }
        };

        handleResize();
        window.addEventListener('resize', handleResize);
        return () => window.removeEventListener('resize', handleResize);
    }, []);

    // Initialize node positions (force layout)
    useEffect(() => {
        const nodes = topology.nodes;
        if (nodes.length === 0) return;

        // Initialize positions if not done
        if (nodesRef.current.length !== nodes.length) {
            const cx = canvasSize.width / 2;
            const cy = canvasSize.height / 2;
            nodesRef.current = nodes.map((n, i) => {
                const angle = (i / nodes.length) * Math.PI * 2;
                const radius = Math.min(canvasSize.width, canvasSize.height) * 0.3;
                const isLocal = n.ip === '127.0.0.1' || n.ip.startsWith('192.168') || n.ip.startsWith('10.');
                return {
                    ...n,
                    x: cx + Math.cos(angle) * radius + (Math.random() - 0.5) * 20,
                    y: cy + Math.sin(angle) * radius + (Math.random() - 0.5) * 20,
                    vx: 0, vy: 0,
                    radius: Math.max(5, Math.min(18, 4 + n.conns * 1.2)),
                    isLocal,
                    color: isLocal ? '#3b82f6' : n.conns > 5 ? '#f59e0b' : '#10b981'
                };
            });
        }
    }, [topology, canvasSize]);

    // Animation loop with force simulation
    useEffect(() => {
        const canvas = canvasRef.current;
        if (!canvas) return;

        let animId;
        const w = canvasSize.width;
        const h = canvasSize.height;
        const cx = w / 2;
        const cy = h / 2;
        const centerNode = { x: cx, y: cy, radius: Math.min(20, w * 0.03) };

        function tick() {
            const ctx = canvas.getContext('2d');
            const nodes = nodesRef.current;

            ctx.clearRect(0, 0, w, h);

            // Background
            const bg = ctx.createRadialGradient(cx, cy, 0, cx, cy, Math.max(w, h));
            bg.addColorStop(0, '#0a0f1f');
            bg.addColorStop(1, '#050810');
            ctx.fillStyle = bg;
            ctx.fillRect(0, 0, w, h);

            // Grid
            ctx.strokeStyle = 'rgba(59,130,246,0.03)';
            ctx.lineWidth = 0.5;
            const gridSize = Math.max(30, w / 20);
            for (let x = 0; x < w; x += gridSize) { ctx.beginPath(); ctx.moveTo(x, 0); ctx.lineTo(x, h); ctx.stroke(); }
            for (let y = 0; y < h; y += gridSize) { ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(w, y); ctx.stroke(); }

            // Simple force simulation
            for (let i = 0; i < nodes.length; i++) {
                const n = nodes[i];
                // Pull toward orbit around center
                const dx = cx - n.x, dy = cy - n.y;
                const dist = Math.sqrt(dx * dx + dy * dy);
                const targetDist = Math.min(w, h) * 0.25;
                const force = (dist - targetDist) * 0.002;
                n.vx += (dx / dist) * force;
                n.vy += (dy / dist) * force;

                // Repulsion between nodes
                for (let j = i + 1; j < nodes.length; j++) {
                    const m = nodes[j];
                    const ddx = n.x - m.x, ddy = n.y - m.y;
                    const d2 = ddx * ddx + ddy * ddy;
                    if (d2 < 2500 && d2 > 0) {
                        const repel = 5 / Math.sqrt(d2);
                        n.vx += ddx * repel; n.vy += ddy * repel;
                        m.vx -= ddx * repel; m.vy -= ddy * repel;
                    }
                }

                // Damping
                n.vx *= 0.92; n.vy *= 0.92;
                n.x += n.vx; n.y += n.vy;
                n.x = Math.max(n.radius, Math.min(w - n.radius, n.x));
                n.y = Math.max(n.radius, Math.min(h - n.radius, n.y));
            }

            // Draw connections (edges)
            for (const n of nodes) {
                const alpha = Math.min(0.6, 0.1 + n.conns * 0.05);
                ctx.strokeStyle = `rgba(${n.isLocal ? '59,130,246' : n.conns > 5 ? '245,158,11' : '16,185,129'},${alpha})`;
                ctx.lineWidth = Math.max(0.5, Math.min(2, n.conns * 0.2));
                ctx.beginPath();
                ctx.moveTo(cx, cy);
                ctx.lineTo(n.x, n.y);
                ctx.stroke();

                // Animated dot along the line
                const t = (Date.now() * 0.001 + nodes.indexOf(n) * 0.5) % 1;
                const dotX = cx + (n.x - cx) * t;
                const dotY = cy + (n.y - cy) * t;
                ctx.beginPath();
                ctx.arc(dotX, dotY, 1.5, 0, Math.PI * 2);
                ctx.fillStyle = n.color;
                ctx.fill();
            }

            // Draw center node (LOCAL MACHINE)
            const pulseR = centerNode.radius + Math.sin(Date.now() * 0.003) * 2;
            const glow = ctx.createRadialGradient(cx, cy, 0, cx, cy, pulseR + 12);
            glow.addColorStop(0, 'rgba(59,130,246,0.4)');
            glow.addColorStop(1, 'rgba(59,130,246,0)');
            ctx.fillStyle = glow;
            ctx.beginPath(); ctx.arc(cx, cy, pulseR + 12, 0, Math.PI * 2); ctx.fill();

            ctx.fillStyle = '#0a1428';
            ctx.beginPath(); ctx.arc(cx, cy, centerNode.radius, 0, Math.PI * 2); ctx.fill();
            ctx.strokeStyle = '#3b82f6';
            ctx.lineWidth = 2;
            ctx.beginPath(); ctx.arc(cx, cy, centerNode.radius, 0, Math.PI * 2); ctx.stroke();

            ctx.font = 'bold 7px IBM Plex Mono';
            ctx.fillStyle = '#3b82f6';
            ctx.textAlign = 'center';
            ctx.fillText('LOCAL', cx, cy - 2);
            ctx.font = '6px IBM Plex Mono';
            ctx.fillStyle = '#8899bb';
            ctx.fillText('HOST', cx, cy + 5);

            // Draw nodes
            for (const n of nodes) {
                // Node glow
                const ng = ctx.createRadialGradient(n.x, n.y, 0, n.x, n.y, n.radius + 4);
                ng.addColorStop(0, n.color + '40');
                ng.addColorStop(1, n.color + '00');
                ctx.fillStyle = ng;
                ctx.beginPath(); ctx.arc(n.x, n.y, n.radius + 4, 0, Math.PI * 2); ctx.fill();

                // Node circle
                ctx.fillStyle = '#0a1428';
                ctx.beginPath(); ctx.arc(n.x, n.y, n.radius, 0, Math.PI * 2); ctx.fill();
                ctx.strokeStyle = n.color;
                ctx.lineWidth = 1.5;
                ctx.beginPath(); ctx.arc(n.x, n.y, n.radius, 0, Math.PI * 2); ctx.stroke();

                // IP label
                ctx.font = '5px IBM Plex Mono';
                ctx.fillStyle = n.color;
                ctx.textAlign = 'center';
                ctx.fillText(n.ip, n.x, n.y + n.radius + 8);

                // Connection count inside node
                if (n.radius >= 8) {
                    ctx.font = 'bold 6px IBM Plex Mono';
                    ctx.fillStyle = '#ccc';
                    ctx.fillText(n.conns.toString(), n.x, n.y + 2);
                }
            }

            // Legend
            ctx.textAlign = 'left';
            ctx.font = 'bold 8px IBM Plex Mono';
            ctx.fillStyle = '#3b82f6';
            ctx.fillText('NETWORK TOPOLOGY MAP', 10, 14);
            ctx.font = '6px IBM Plex Mono';
            ctx.fillStyle = '#667799';
            ctx.fillText(`${nodes.length} endpoints | ${devices.length} connections | LIVE`, 10, 24);

            // Legend items
            const legendY = h - 20;
            ctx.fillStyle = '#3b82f6'; ctx.beginPath(); ctx.arc(12, legendY, 3.5, 0, Math.PI * 2); ctx.fill();
            ctx.fillStyle = '#667799'; ctx.font = '6px IBM Plex Mono'; ctx.fillText('LOCAL', 20, legendY + 2);

            ctx.fillStyle = '#10b981'; ctx.beginPath(); ctx.arc(65, legendY, 3.5, 0, Math.PI * 2); ctx.fill();
            ctx.fillStyle = '#667799'; ctx.fillText('EXTERNAL', 73, legendY + 2);

            ctx.fillStyle = '#f59e0b'; ctx.beginPath(); ctx.arc(145, legendY, 3.5, 0, Math.PI * 2); ctx.fill();
            ctx.fillStyle = '#667799'; ctx.fillText('HIGH TRAFFIC', 153, legendY + 2);

            ctx.textAlign = 'left';

            setFrame(f => f + 1);
            animId = requestAnimationFrame(tick);
        }

        tick();
        return () => cancelAnimationFrame(animId);
    }, [topology, canvasSize, devices]);

    return (
        <div 
            ref={containerRef}
            style={{ 
                position: 'relative', 
                width: '100%', 
                maxWidth: '600px',
                aspectRatio: '1 / 1',
                marginBottom: '16px'
            }}
        >
            <canvas
                ref={canvasRef}
                width={canvasSize.width}
                height={canvasSize.height}
                style={{
                    width: '100%',
                    height: '100%',
                    borderRadius: '4px',
                    border: '1px solid var(--border)',
                    background: '#050810',
                    display: 'block'
                }}
            />
        </div>
    );
}
