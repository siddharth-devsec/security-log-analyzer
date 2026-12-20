const DEFAULT_WS_URL =
  import.meta.env.VITE_WS_URL ||
  "ws://127.0.0.1:8000/ws/live";

const RECONNECT_DELAY = 3000;
const HEARTBEAT_INTERVAL = 25000;

export class SOCWebSocket {
  constructor({
    onMessage,
    onOpen,
    onClose,
    onError,
  } = {}) {
    this.url = DEFAULT_WS_URL;

    this.socket = null;
    this.reconnectTimer = null;
    this.heartbeatTimer = null;

    this.shouldReconnect = true;
    this.isConnecting = false;

    this.onMessage = onMessage;
    this.onOpen = onOpen;
    this.onClose = onClose;
    this.onError = onError;
  }

  connect() {
    if (
      this.socket &&
      (
        this.socket.readyState === WebSocket.OPEN ||
        this.socket.readyState === WebSocket.CONNECTING
      )
    ) {
      return;
    }

    if (this.isConnecting) {
      return;
    }

    this.isConnecting = true;

    try {
      this.socket = new WebSocket(this.url);

      this.socket.onopen = () => {
        this.isConnecting = false;

        this.startHeartbeat();

        if (this.onOpen) {
          this.onOpen();
        }
      };

      this.socket.onmessage = (event) => {
        try {
          const message = JSON.parse(event.data);

          if (this.onMessage) {
            this.onMessage(message);
          }
        } catch (error) {
          console.error(
            "Invalid WebSocket message:",
            error
          );
        }
      };

      this.socket.onerror = (error) => {
        this.isConnecting = false;

        if (this.onError) {
          this.onError(error);
        }
      };

      this.socket.onclose = () => {
        this.isConnecting = false;

        this.stopHeartbeat();

        if (this.onClose) {
          this.onClose();
        }

        this.scheduleReconnect();
      };
    } catch (error) {
      this.isConnecting = false;

      if (this.onError) {
        this.onError(error);
      }

      this.scheduleReconnect();
    }
  }

  scheduleReconnect() {
    if (!this.shouldReconnect) {
      return;
    }

    if (this.reconnectTimer) {
      return;
    }

    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null;
      this.connect();
    }, RECONNECT_DELAY);
  }

  startHeartbeat() {
    this.stopHeartbeat();

    this.heartbeatTimer = setInterval(() => {
      this.send({
        type: "ping",
      });
    }, HEARTBEAT_INTERVAL);
  }

  stopHeartbeat() {
    if (this.heartbeatTimer) {
      clearInterval(this.heartbeatTimer);
      this.heartbeatTimer = null;
    }
  }

  send(message) {
    if (
      !this.socket ||
      this.socket.readyState !== WebSocket.OPEN
    ) {
      return false;
    }

    try {
      this.socket.send(
        JSON.stringify(message)
      );

      return true;
    } catch (error) {
      console.error(
        "WebSocket send failed:",
        error
      );

      return false;
    }
  }

  requestStatus() {
    return this.send({
      type: "status",
    });
  }

  disconnect() {
    this.shouldReconnect = false;

    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }

    this.stopHeartbeat();

    if (this.socket) {
      this.socket.close();
      this.socket = null;
    }

    this.isConnecting = false;
  }
}

export function createSOCWebSocket(options = {}) {
  return new SOCWebSocket(options);
}

export default SOCWebSocket;