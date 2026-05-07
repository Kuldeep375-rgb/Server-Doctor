require('dotenv').config();
const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
const cors = require('cors');

// 🔥 CONFIGURATION
const app = express();
app.use(cors());
app.use(express.json());

const server = http.createServer(app);
const io = new Server(server, {
    cors: { origin: "*", methods: ["GET", "POST"] } // Allow Frontend & Agents
});

// 💾 IN-MEMORY DATABASE (RAM Storage for Dev Mode)
let NODES = {}; // Connected Agents ka data yahan rahega
let LICENSE_CONFIG = {
    key: "DEMO-LICENSE-KEY",
    clientName: "Admin Root",
    allowedNodes: 10, // Default Limit
    expiry: "2030-12-31" // Future Date
};

// ==========================================
// 🚀 API ROUTES (Frontend ke liye)
// ==========================================

// 1. Get All Live Nodes
app.get('/api/nodes', (req, res) => {
    const nodesList = Object.values(NODES); 
    res.json({ 
        success: true, 
        nodes: nodesList,
        license: {
            limit: LICENSE_CONFIG.allowedNodes,
            active: nodesList.length,
            client: LICENSE_CONFIG.clientName
        }
    });
});

// 2. Update License Key (Manual Paste Method)
app.post('/api/license/update', (req, res) => {
    const { newKey } = req.body;
    
    // Simple Validation Logic (Baad me Encryption layenge)
    if(newKey && newKey.startsWith("SK-")) {
        LICENSE_CONFIG.allowedNodes += 5; // Demo: Limit badha di
        console.log(`🔓 License Upgraded! New Limit: ${LICENSE_CONFIG.allowedNodes}`);
        
        // Frontend ko turant update bhejo
        io.emit('license_updated', LICENSE_CONFIG);
        
        res.json({ success: true, message: "✅ License Upgraded Successfully!", newLimit: LICENSE_CONFIG.allowedNodes });
    } else {
        res.status(400).json({ error: "❌ Invalid License Key Signature" });
    }
});

// ==========================================
// 🔌 SOCKET.IO LOGIC (The Real Engine)
// ==========================================

io.on('connection', (socket) => {
    // console.log(`⚡ New Connection: ${socket.id}`);

    // 👉 1. AGENT JOIN EVENT (Jab Agent 56.10 connect karega)
    socket.on('register_agent', (agentData) => {
        
        // License Limit Check
        const currentCount = Object.keys(NODES).length;
        if (currentCount >= LICENSE_CONFIG.allowedNodes) {
            console.log(`🚫 Blocked Node ${agentData.hostname}: License Limit Reached`);
            socket.emit('error_license', "LICENSE LIMIT REACHED");
            return;
        }

        console.log(`✅ AGENT LINKED: ${agentData.hostname} (${agentData.ip})`);
        
        // RAM Database update
        NODES[socket.id] = {
            id: socket.id,
            ...agentData,
            status: "ONLINE",
            lastSeen: new Date()
        };

        // 🔥 Frontend ko batao: "Naya Server Aaya!"
        io.emit('node_update', Object.values(NODES));
    });

    // 👉 2. LIVE METRICS STREAM (Agent har second bhejega)
    socket.on('metrics_pulse', (data) => {
        if (NODES[socket.id]) {
            // Update Data in RAM
            NODES[socket.id].metrics = data;
            
            // Forward to Frontend (Dashboard graph hilane ke liye)
            io.emit('live_pulse', { id: socket.id, metrics: data });
        }
    });

    // 👉 3. DISCONNECT (Agar Agent mar gaya/internet gaya)
    socket.on('disconnect', () => {
        if (NODES[socket.id]) {
            console.log(`❌ NODE LOST: ${NODES[socket.id].hostname}`);
            
            // Mark as OFFLINE immediately
            NODES[socket.id].status = "OFFLINE";
            io.emit('node_update', Object.values(NODES));
            
            // 30 sec baad memory se uda denge (Auto-Cleanup)
            setTimeout(() => {
                if(NODES[socket.id] && NODES[socket.id].status === "OFFLINE") {
                    delete NODES[socket.id];
                    io.emit('node_update', Object.values(NODES));
                }
            }, 30000);
        }
    });
});

// ==========================================
// 🔥 START ENGINE
// ==========================================
const PORT = 5000;
server.listen(PORT, '0.0.0.0', () => {
    console.log(`
    🚀 CORE ORCHESTRATOR STARTED!
    ----------------------------------------
    🔗 URL: http://localhost:${PORT}
    🔑 License Nodes: ${LICENSE_CONFIG.allowedNodes}
    📡 Socket Mode: ACTIVE
    ----------------------------------------
    Waiting for Agents to connect...
    `);
});
