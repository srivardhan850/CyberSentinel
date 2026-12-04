from fastapi import WebSocket
from ..security.auth import resolve_token
from ..database import SessionLocal

class ConnectionManager:
    def __init__(self, session_factory=SessionLocal):
        self.session_factory = session_factory
        self.connections: list[WebSocket] = []
        self.tokens: dict[WebSocket, str] = {}

    def disconnect(self, socket: WebSocket):
        self.tokens.pop(socket, None)
        if socket in self.connections:
            self.connections.remove(socket)

    async def broadcast(self, message: dict):
        for socket in self.connections[:]:
            try:
                with self.session_factory() as db:
                    resolve_token(self.tokens.get(socket, ""), db)
                await socket.send_json(message)
            except Exception:
                self.disconnect(socket)


manager = ConnectionManager()
