import { useState, useRef, useEffect } from 'react';

const API = 'http://localhost:3001';

export default function ChatTerminal() {
    const [messages, setMessages] = useState([
        { sender: 'ai', content: 'ALISS CORE v1.0 online.\nAll sensors active. 4 agents initialized.\nType a command or ask a question. I have real-time access to your system.\n\n> Try: "what is happening?" or "show suspicious processes"' }
    ]);
    const [input, setInput] = useState('');
    const [loading, setLoading] = useState(false);
    const bodyRef = useRef(null);

    useEffect(() => {
        if (bodyRef.current) {
            bodyRef.current.scrollTop = bodyRef.current.scrollHeight;
        }
    }, [messages, loading]);

    const sendMessage = async (e) => {
        e.preventDefault();
        if (!input.trim() || loading) return;

        const userMsg = input.trim();
        setInput('');
        setMessages(prev => [...prev, { sender: 'user', content: userMsg }]);
        setLoading(true);

        try {
            const res = await fetch(`${API}/api/chat`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ message: userMsg })
            });
            const data = await res.json();
            setMessages(prev => [...prev, { sender: 'ai', content: data.response || data.error || 'No response.' }]);
        } catch (err) {
            setMessages(prev => [...prev, { sender: 'ai', content: `[ERROR] ${err.message}. Is the backend running on port 3001?` }]);
        }
        setLoading(false);
    };

    return (
        <div className="panel panel-chat">
            <div className="panel-header">
                <span className="panel-label">
                    <span className="icon">{'>'}</span>
                    ALISS CORE // <span className="accent" style={{ color: 'var(--purple)' }}>CHAT TERMINAL</span>
                </span>
                <span className="badge badge-success">
                    <span className="pulse-dot green" style={{ width: '4px', height: '4px', marginRight: '4px' }}></span>
                    CONNECTED
                </span>
            </div>
            <div className="panel-body" ref={bodyRef}>
                {messages.map((msg, i) => (
                    <div key={i} className="chat-msg">
                        <div className={`sender ${msg.sender}`}>
                            {msg.sender === 'user' ? '> ANALYST' : '◈ ALISS CORE'}
                        </div>
                        <div className={`content ${msg.sender === 'ai' ? 'ai-content' : ''}`}>
                            {msg.content}
                        </div>
                    </div>
                ))}
                {loading && (
                    <div className="chat-typing" style={{ color: 'var(--dim)', fontStyle: 'italic' }}>
                        ALISS CORE // generating response (local model may take 30-60s)...
                    </div>
                )}
            </div>
            <form onSubmit={sendMessage} className="terminal-input-row">
                <span className="prompt">{'>'}</span>
                <input
                    type="text"
                    value={input}
                    onChange={(e) => setInput(e.target.value)}
                    placeholder="Type a command or question..."
                    disabled={loading}
                    autoFocus
                />
            </form>
        </div>
    );
}
