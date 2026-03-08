const Database = require('better-sqlite3');
const path = require('path');

const dbPath = path.join(__dirname, 'aliss.db');
const db = new Database(dbPath);

// Enable WAL mode for better concurrent read performance
db.pragma('journal_mode = WAL');

// Create tables
db.exec(`
  CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    agent TEXT NOT NULL,
    type TEXT NOT NULL,
    severity TEXT DEFAULT 'info',
    description TEXT,
    data TEXT,
    timestamp DATETIME DEFAULT (datetime('now','localtime'))
  );

  CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    severity TEXT NOT NULL,
    message TEXT NOT NULL,
    resolved INTEGER DEFAULT 0,
    timestamp DATETIME DEFAULT (datetime('now','localtime'))
  );

  CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    attack_profile TEXT,
    timeline TEXT,
    action_taken TEXT,
    report_path TEXT,
    timestamp DATETIME DEFAULT (datetime('now','localtime'))
  );

  CREATE TABLE IF NOT EXISTS agent_status (
    agent_name TEXT PRIMARY KEY,
    status TEXT DEFAULT 'STANDBY',
    last_action TEXT,
    timestamp DATETIME DEFAULT (datetime('now','localtime'))
  );
`);

// Seed agent statuses
const upsertAgent = db.prepare(`
  INSERT OR REPLACE INTO agent_status (agent_name, status, last_action, timestamp)
  VALUES (?, ?, ?, datetime('now','localtime'))
`);

const seedAgents = db.transaction(() => {
  upsertAgent.run('HAWK', 'HUNTING', 'Initializing scanners...');
  upsertAgent.run('IRIS', 'STANDBY', 'Awaiting threat signal...');
  upsertAgent.run('AEGIS', 'STANDBY', 'Defense systems ready.');
  upsertAgent.run('SCRIBE', 'WRITING', 'Logging system boot...');
  upsertAgent.run('AEGIS-X', 'MONITORING', 'VLM + CTI correlation active');
});

seedAgents();

// Helper functions
const insertEvent = db.prepare(`
  INSERT INTO events (agent, type, severity, description, data)
  VALUES (?, ?, ?, ?, ?)
`);

const insertAlert = db.prepare(`
  INSERT INTO alerts (severity, message)
  VALUES (?, ?)
`);

const insertIncident = db.prepare(`
  INSERT INTO incidents (attack_profile, timeline, action_taken, report_path)
  VALUES (?, ?, ?, ?)
`);

const updateAgentStatus = db.prepare(`
  INSERT OR REPLACE INTO agent_status (agent_name, status, last_action, timestamp)
  VALUES (?, ?, ?, datetime('now','localtime'))
`);

const getRecentEvents = db.prepare(`
  SELECT * FROM events ORDER BY id DESC LIMIT ?
`);

const getActiveAlerts = db.prepare(`
  SELECT * FROM alerts WHERE resolved = 0 ORDER BY id DESC LIMIT ?
`);

const getAllAgentStatus = db.prepare(`
  SELECT * FROM agent_status
`);

const getRecentIncidents = db.prepare(`
  SELECT * FROM incidents ORDER BY id DESC LIMIT ?
`);

module.exports = {
  db,
  insertEvent,
  insertAlert,
  insertIncident,
  updateAgentStatus,
  getRecentEvents,
  getActiveAlerts,
  getAllAgentStatus,
  getRecentIncidents
};
