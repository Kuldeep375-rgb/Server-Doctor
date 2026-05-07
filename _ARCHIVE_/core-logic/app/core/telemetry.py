import datetime

class TelemetryStreamer:
    def __init__(self):
        self.connections = []

    async def connect(self, ws):
        await ws.accept()
        self.connections.append(ws)

    def disconnect(self, ws):
        if ws in self.connections:
            self.connections.remove(ws)

    async def emit(self, level: str, source: str, msg: str):
        payload = {
            "timestamp": datetime.datetime.now().strftime("%I:%M:%S %p"),
            "level": level.upper(),
            "source": source.upper(),
            "message": msg
        }
        for ws in self.connections:
            try:
                await ws.send_json(payload)
            except:
                pass

streamer = TelemetryStreamer()
