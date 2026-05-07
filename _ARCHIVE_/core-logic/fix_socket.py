import os

filepath = "/root/server-doctor-core/app/main.py"
with open(filepath, "r") as f:
    content = f.read()

if "websocket_telemetry" not in content:
    print("Injecting WebSocket Engine...")
    
    # 1. Add imports at the top
    if "WebSocket" not in content:
        content = "from fastapi import WebSocket, WebSocketDisconnect\nfrom app.core.telemetry import streamer\n" + content
    
    # 2. Add WebSocket Route at the bottom
    ws_route = """
@app.websocket("/ws/telemetry")
async def websocket_telemetry(websocket: WebSocket):
    await streamer.connect(websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        streamer.disconnect(websocket)
"""
    content += ws_route
    
    with open(filepath, "w") as f:
        f.write(content)
    print("✅ WebSocket Engine injected successfully!")
else:
    print("✅ WebSocket Engine already exists.")
