"""WebSocket connection manager for the real-time SOC dashboard."""

from __future__ import annotations

import asyncio
from typing import Any, Optional

from fastapi import WebSocket


class ConnectionManager:
    """Track active dashboard connections and broadcast JSON messages."""

    def __init__(self) -> None:
        self.active_connections: list[WebSocket] = []
        self._event_loop: Optional[asyncio.AbstractEventLoop] = None

    @property
    def client_count(self) -> int:
        return len(self.active_connections)

    def set_event_loop(
        self,
        loop: asyncio.AbstractEventLoop,
    ) -> None:
        self._event_loop = loop

    async def connect(
        self,
        websocket: WebSocket,
    ) -> None:
        await websocket.accept()

        if websocket not in self.active_connections:
            self.active_connections.append(websocket)

    def disconnect(
        self,
        websocket: WebSocket,
    ) -> None:
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)

    async def send_personal_message(
        self,
        message: dict[str, Any],
        websocket: WebSocket,
    ) -> None:
        try:
            await websocket.send_json(message)
        except Exception:
            self.disconnect(websocket)

    async def broadcast(
        self,
        message: dict[str, Any],
    ) -> None:
        """
        Broadcast JSON to all connected SOC dashboards.

        Dead connections are removed automatically.
        """
        disconnected: list[WebSocket] = []

        for websocket in list(self.active_connections):
            try:
                await websocket.send_json(message)
            except Exception:
                disconnected.append(websocket)

        for websocket in disconnected:
            self.disconnect(websocket)

    def broadcast_sync(
        self,
        message: dict[str, Any],
    ) -> None:
        """
        Safely schedule an async broadcast from synchronous FastAPI
        analysis code running in a worker thread.

        The method intentionally does not block the analysis pipeline.
        """
        loop = self._event_loop

        if loop is None or not loop.is_running():
            return

        try:
            asyncio.run_coroutine_threadsafe(
                self.broadcast(message),
                loop,
            )
        except RuntimeError:
            # The server is shutting down or the event loop is no longer
            # accepting scheduled work.
            return


manager = ConnectionManager()
