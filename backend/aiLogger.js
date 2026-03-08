// ═══════════════════════════════════════════════════════════
// AI Decision Logger & Tool Tracker
// Tracks all AI decisions, tool executions, and system events
// ═══════════════════════════════════════════════════════════

const eventLog = [];
const maxLogSize = 500;

class AIDecisionLogger {
    constructor() {
        this.decisions = [];
        this.toolExecutions = [];
        this.events = [];
    }

    // Log AI-made decision
    logDecision(agent, decision, reasoning, confidence = 0) {
        const entry = {
            id: Date.now(),
            timestamp: new Date().toISOString(),
            type: 'AI_DECISION',
            agent,
            decision,
            reasoning,
            confidence,
            severity: confidence > 0.8 ? 'HIGH' : confidence > 0.5 ? 'MEDIUM' : 'LOW'
        };
        
        this.decisions.push(entry);
        eventLog.push(entry);
        return entry;
    }

    // Log tool execution
    logToolExecution(toolId, toolName, category, params, status, result = null) {
        const entry = {
            id: Date.now(),
            timestamp: new Date().toISOString(),
            type: 'TOOL_EXECUTION',
            toolId,
            toolName,
            category,
            params,
            status, // SUCCESS, ERROR, PENDING
            result,
            severity: status === 'ERROR' ? 'HIGH' : status === 'SUCCESS' ? 'INFO' : 'MEDIUM'
        };
        
        this.toolExecutions.push(entry);
        eventLog.push(entry);
        return entry;
    }

    // Log system event
    logEvent(type, description, data = {}, severity = 'INFO') {
        const entry = {
            id: Date.now(),
            timestamp: new Date().toISOString(),
            type,
            description,
            data,
            severity
        };
        
        this.events.push(entry);
        eventLog.push(entry);
        return entry;
    }

    // Get all decisions for an agent
    getAgentDecisions(agent) {
        return this.decisions.filter(d => d.agent === agent);
    }

    // Get tool execution history
    getToolHistory(toolId = null) {
        if (toolId) {
            return this.toolExecutions.filter(t => t.toolId === toolId);
        }
        return this.toolExecutions;
    }

    // Get recent events (with pagination)
    getRecentEvents(limit = 50, offset = 0) {
        return eventLog
            .sort((a, b) => new Date(b.timestamp) - new Date(a.timestamp))
            .slice(offset, offset + limit);
    }

    // Get events by type
    getEventsByType(type, limit = 50) {
        return eventLog
            .filter(e => e.type === type)
            .sort((a, b) => new Date(b.timestamp) - new Date(a.timestamp))
            .slice(0, limit);
    }

    // Get high-confidence AI decisions
    getHighConfidenceDecisions(minConfidence = 0.7) {
        return this.decisions
            .filter(d => d.confidence >= minConfidence)
            .sort((a, b) => new Date(b.timestamp) - new Date(a.timestamp));
    }

    // Get tool execution stats
    getToolStats() {
        const stats = {};
        
        this.toolExecutions.forEach(execution => {
            if (!stats[execution.toolName]) {
                stats[execution.toolName] = {
                    total: 0,
                    success: 0,
                    error: 0,
                    category: execution.category
                };
            }
            
            stats[execution.toolName].total++;
            if (execution.status === 'SUCCESS') {
                stats[execution.toolName].success++;
            } else if (execution.status === 'ERROR') {
                stats[execution.toolName].error++;
            }
        });
        
        return stats;
    }

    // Get all decisions made in timeframe
    getDecisionTimeline(startTime, endTime) {
        const start = new Date(startTime);
        const end = new Date(endTime);
        
        return this.decisions
            .filter(d => {
                const t = new Date(d.timestamp);
                return t >= start && t <= end;
            })
            .sort((a, b) => new Date(a.timestamp) - new Date(b.timestamp));
    }

    // Get comprehensive audit trail
    getAuditTrail(limit = 100) {
        return eventLog
            .sort((a, b) => new Date(b.timestamp) - new Date(a.timestamp))
            .slice(0, limit)
            .map(entry => ({
                time: new Date(entry.timestamp).toLocaleTimeString(),
                type: entry.type,
                description: entry.description || entry.decision || entry.toolName || 'System event',
                severity: entry.severity,
                agent: entry.agent
            }));
    }

    // Maintenance: trim log size
    prune() {
        if (eventLog.length > maxLogSize) {
            eventLog.splice(0, eventLog.length - maxLogSize);
        }
    }

    // Export all logs
    exportLogs() {
        return {
            decisions: this.decisions,
            toolExecutions: this.toolExecutions,
            events: this.events,
            totalEvents: eventLog.length,
            exportTime: new Date().toISOString()
        };
    }
}

const logger = new AIDecisionLogger();

// Run pruning every minute
setInterval(() => {
    logger.prune();
}, 60000);

module.exports = {
    logger,
    logDecision: (agent, decision, reasoning, confidence) => logger.logDecision(agent, decision, reasoning, confidence),
    logToolExecution: (toolId, toolName, category, params, status, result) => logger.logToolExecution(toolId, toolName, category, params, status, result),
    logEvent: (type, description, data, severity) => logger.logEvent(type, description, data, severity),
    getRecentEvents: (limit, offset) => logger.getRecentEvents(limit, offset),
    getEventsByType: (type, limit) => logger.getEventsByType(type, limit),
    getToolStats: () => logger.getToolStats(),
    getAuditTrail: (limit) => logger.getAuditTrail(limit),
    exportLogs: () => logger.exportLogs(),
    getHighConfidenceDecisions: (minConfidence) => logger.getHighConfidenceDecisions(minConfidence)
};
