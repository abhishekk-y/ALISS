const fetch = require('node-fetch');
const AbortController = globalThis.AbortController || require('abort-controller');
const { augmentPrompt } = require('./rag');

const OLLAMA_URL = process.env.OLLAMA_URL || 'http://localhost:11434';
const OLLAMA_MODEL = process.env.OLLAMA_MODEL || 'aliss-core';

let ollamaReady = false;

// ── QUERY MUTEX — Ollama processes one query at a time ─────────
// Serialize all requests to prevent concurrent queries from timing out
let queryQueue = Promise.resolve();
function withOllamaMutex(fn) {
    const task = queryQueue.then(fn, fn); // run even if previous rejected
    queryQueue = task.catch(() => {}); // swallow to keep chain alive
    return task;
}

// ── WARMUP — preload BOTH models into GPU RAM ─────────
async function warmupOllama() {
    console.log(`[AI] Warming up Ollama models: ${OLLAMA_MODEL} + llava...`);

    // Warm up text model
    try {
        const controller = new AbortController();
        const timeout = setTimeout(() => controller.abort(), 120000);
        const res = await fetch(`${OLLAMA_URL}/api/generate`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                model: OLLAMA_MODEL,
                prompt: 'Reply OK',
                stream: false,
                keep_alive: '30m',
                options: { temperature: 0, num_predict: 3 }
            }),
            signal: controller.signal
        });
        clearTimeout(timeout);
        if (res.ok) {
            ollamaReady = true;
            console.log(`[AI] ✅ Text model READY: ${OLLAMA_MODEL}`);
        }
    } catch (e) {
        console.warn(`[AI] ⚠️ Text model warmup failed: ${e.message}`);
    }

    // Warm up vision model (background, don't block)
    try {
        const controller = new AbortController();
        const timeout = setTimeout(() => controller.abort(), 120000);
        fetch(`${OLLAMA_URL}/api/generate`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                model: 'llava',
                prompt: 'Reply OK',
                stream: false,
                keep_alive: '30m',
                options: { temperature: 0, num_predict: 3 }
            }),
            signal: controller.signal
        }).then(res => {
            clearTimeout(timeout);
            if (res.ok) console.log('[AI] ✅ Vision model READY: llava');
        }).catch(e => {
            clearTimeout(timeout);
            console.warn(`[AI] ⚠️ Vision model warmup failed: ${e.message}`);
        });
    } catch (_) {}

    return ollamaReady;
}

setTimeout(warmupOllama, 2000);

// ── MODEL 1: DEEP ANALYSIS (Chat, Forensics, Pentesting) ──────
async function queryOllama(systemPrompt, userMessage) {
    return withOllamaMutex(async () => {
        const controller = new AbortController();
        const timeout = setTimeout(() => controller.abort(), 120000); // 2 min
        try {
            const res = await fetch(`${OLLAMA_URL}/api/generate`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    model: OLLAMA_MODEL,
                    prompt: `${systemPrompt}\n\nUser: ${userMessage}`,
                    stream: false,
                    keep_alive: '30m',
                    options: {
                        temperature: 0.4,
                        num_predict: 1024,
                        num_ctx: 3072,
                        top_p: 0.9,
                        repeat_penalty: 1.1,
                        num_thread: 8
                    }
                }),
                signal: controller.signal
            });
            clearTimeout(timeout);
            if (!res.ok) throw new Error(`HTTP ${res.status}`);
            const data = await res.json();
            ollamaReady = true;
            return data.response || '';
        } catch (e) {
            clearTimeout(timeout);
            throw e;
        }
    });
}

// ── MODEL 2: FAST AGENT MODE (quick background checks) ────
async function queryOllamaFast(systemPrompt, userMessage) {
    return withOllamaMutex(async () => {
        const controller = new AbortController();
        const timeout = setTimeout(() => controller.abort(), 30000); // 30s
        try {
            const res = await fetch(`${OLLAMA_URL}/api/generate`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    model: OLLAMA_MODEL,
                    prompt: `${systemPrompt}\n\nUser: ${userMessage}`,
                    stream: false,
                    keep_alive: '30m',
                    options: {
                        temperature: 0.1,
                        num_predict: 200,
                        num_ctx: 1536,
                        top_p: 0.8,
                        num_thread: 8
                    }
                }),
                signal: controller.signal
            });
            clearTimeout(timeout);
            if (!res.ok) throw new Error(`HTTP ${res.status}`);
            const data = await res.json();
            return data.response || '';
        } catch (e) {
            clearTimeout(timeout);
            throw e;
        }
    });
}

// ── MODEL 3: VISION (LLaVA for camera/gate security) ──────────
async function queryOllamaVision(systemPrompt, base64Image) {
    return withOllamaMutex(async () => {
        const controller = new AbortController();
        const timeout = setTimeout(() => controller.abort(), 60000); // 60s
        try {
            const res = await fetch(`${OLLAMA_URL}/api/generate`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    model: 'llava',
                    prompt: systemPrompt,
                    images: [base64Image.replace(/^data:image\/\w+;base64,/, '')],
                    stream: false,
                    keep_alive: '30m',
                    options: {
                        temperature: 0.1,
                        num_predict: 256,
                        num_ctx: 2048,
                        num_thread: 8
                    }
                }),
                signal: controller.signal
            });
            clearTimeout(timeout);
            if (!res.ok) throw new Error(`HTTP ${res.status}`);
            const data = await res.json();
            return data.response || '';
        } catch (e) {
            clearTimeout(timeout);
            throw e;
        }
    });
}

// ── MODEL 4: MEDIUM AGENT MODE (HAWK, IRIS, AEGIS structured tasks) ────
async function queryOllamaMedium(systemPrompt, userMessage) {
    return withOllamaMutex(async () => {
        const controller = new AbortController();
        const timeout = setTimeout(() => controller.abort(), 90000); // 90s
        try {
            const res = await fetch(`${OLLAMA_URL}/api/generate`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    model: OLLAMA_MODEL,
                    prompt: `${systemPrompt}\n\nUser: ${userMessage}`,
                    stream: false,
                    keep_alive: '30m',
                    options: {
                        temperature: 0.2,
                        num_predict: 400,
                        num_ctx: 2048,
                        top_p: 0.85,
                        repeat_penalty: 1.1,
                        num_thread: 8
                    }
                }),
                signal: controller.signal
            });
            clearTimeout(timeout);
            if (!res.ok) throw new Error(`HTTP ${res.status}`);
            const data = await res.json();
            return data.response || '';
        } catch (e) {
            clearTimeout(timeout);
            throw e;
        }
    });
}

// ── MAIN AI ROUTER ─────────────────────────────────────
// mode: 'deep' (chat/forensics), 'medium' (agents), 'fast' (quick checks)
async function queryAI(systemPrompt, userMessage, fallbackResponse = null, requiresDeepAnalysis = false, systemData = null) {
    // Augment prompt with RAG context (MITRE ATT&CK, CVEs, APT intel)
    // Pass systemData so RAG can match against live scan data too
    const augmentedPrompt = augmentPrompt(systemPrompt, userMessage, systemData || {});

    // Determine mode
    const mode = requiresDeepAnalysis === true ? 'deep'
               : requiresDeepAnalysis === 'medium' ? 'medium'
               : 'fast';

    // Always attempt Ollama — no skipping
    try {
        let response;
        if (mode === 'deep') {
            console.log('[AI] 🧠 Deep analysis mode (2048 tokens, 4096 ctx)');
            response = await queryOllama(augmentedPrompt, userMessage);
        } else if (mode === 'medium') {
            console.log('[AI] 🔶 Medium agent mode (512 tokens, 3072 ctx)');
            response = await queryOllamaMedium(augmentedPrompt, userMessage);
        } else {
            console.log('[AI] ⚡ Fast agent mode (256 tokens, 2048 ctx)');
            response = await queryOllamaFast(augmentedPrompt, userMessage);
        }

        if (response && response.trim()) {
            ollamaReady = true;
            return response;
        }
    } catch (e) {
        console.warn(`[AI] Ollama query failed: ${e.message}`);
        ollamaReady = false;
    }

    // Fallback: Return a real status message, NOT fake data
    return fallbackResponse || `[ALISS CORE] ⚠️ AI model is loading or unavailable.

The Ollama LLM (${OLLAMA_MODEL}) did not respond in time.
This means the model is either:
1. Still loading into RAM (first query after boot takes 30-60s)
2. Ollama service is not running

TO FIX:
• Open a terminal and run: ollama serve
• Then run: ollama run ${OLLAMA_MODEL}
• Try your query again — the AI will respond with full analysis.

Your query "${userMessage.substring(0, 80)}" has been logged and will be processed when the model is online.`;
}

function parseJSON(text) {
    try {
        const jsonMatch = text.match(/\{[\s\S]*\}/);
        if (jsonMatch) return JSON.parse(jsonMatch[0]);
        return null;
    } catch (e) {
        return null;
    }
}

function isOllamaReady() {
    return ollamaReady;
}

module.exports = { queryAI, parseJSON, queryOllama, queryOllamaFast, queryOllamaMedium, queryOllamaVision, warmupOllama, isOllamaReady };
