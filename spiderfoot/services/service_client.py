#!/usr/bin/env python3
# -------------------------------------------------------------------------------
# Name:         service_client
# Purpose:      JSON-over-HTTP calls between SpiderFoot services.
#
# Author:       Van1sh
# Created:      2025-07-08
# Copyright:    (c) Van1sh  2025
# Licence:      MIT
# -------------------------------------------------------------------------------

from __future__ import annotations

"""
SpiderFoot service client and server: JSON over HTTP between services.

Upstream also had a gRPC path; its stubs were never generated in this project, so every call already used HTTP. The
gRPC code was removed in 6.2.1 (this module was ``grpc_service``).

Usage (client)::

    from spiderfoot.services.service_client import ServiceClient

    scanner = ServiceClient("scanner", "sf-scanner:5003")
    result = scanner.call("SubmitScan", {
        "scan_name": "Test",
        "target": "example.com",
    })

Usage (server)::

    from spiderfoot.services.service_client import ServiceServer

    server = ServiceServer("scanner", port=5003)
    server.register("SubmitScan", handle_submit_scan)
    server.start()
"""

import json
import logging
import threading
from http.client import HTTPConnection
from http.server import HTTPServer, BaseHTTPRequestHandler
from typing import Any, Callable
from urllib.parse import urlparse

log = logging.getLogger("spiderfoot.service_client")

# ---------------------------------------------------------------------------
# Service Client — calls remote services
# ---------------------------------------------------------------------------

class ServiceClient:
    """Client for calling remote SpiderFoot services over JSON-over-HTTP."""

    def __init__(self, service_name: str, endpoint: str,
                 timeout: float = 30.0) -> None:
        """
        Args:
            service_name: Logical service name (scanner, data, etc.).
            endpoint: Host:port of the remote service.
            timeout: Default call timeout in seconds.
        """
        self.service_name = service_name
        self.endpoint = endpoint
        self.timeout = timeout

    def call(self, method: str, payload: dict[str, Any] = None,
             timeout: float | None = None) -> dict[str, Any]:
        """Call a remote service method.

        Args:
            method: RPC method name (e.g., "SubmitScan").
            payload: Request data as a dict.
            timeout: Override default timeout.

        Returns:
            Response data as a dict.

        Raises:
            ServiceCallError: On communication failure.
        """
        payload = payload or {}
        timeout = timeout or self.timeout

        return self._call_http(method, payload, timeout)

    def _call_http(self, method: str, payload: dict,
                   timeout: float) -> dict:
        """Make an HTTP POST call."""
        parsed = urlparse(f"http://{self.endpoint}")
        host = parsed.hostname or self.endpoint.split(":")[0]
        port = parsed.port or int(self.endpoint.split(":")[-1])

        try:
            conn = HTTPConnection(host, port, timeout=timeout)
            body = json.dumps(payload).encode("utf-8")
            path = f"/rpc/{self.service_name}/{method}"

            conn.request("POST", path, body=body, headers={
                "Content-Type": "application/json",
                "X-Service": self.service_name,
            })

            resp = conn.getresponse()
            data = resp.read().decode("utf-8")
            conn.close()

            if resp.status != 200:
                raise ServiceCallError(
                    f"{method} failed: HTTP {resp.status}: {data}")

            return json.loads(data)

        except ServiceCallError:
            raise
        except (json.JSONDecodeError, ValueError, OSError) as e:
            raise ServiceCallError(
                f"Failed to call {self.service_name}.{method}: {e}") from e

    def health_check(self) -> dict:
        """Check the health of the remote service."""
        try:
            return self.call("HealthCheck", {}, timeout=5.0)
        except Exception as e:
            return {"status": "unreachable", "error": str(e)}


class ServiceCallError(Exception):
    """Raised when a service call fails."""
    pass


# ---------------------------------------------------------------------------
# Service Server — hosts RPC endpoints
# ---------------------------------------------------------------------------

class ServiceServer:
    """Lightweight RPC server for SpiderFoot services.

    Registers method handlers and serves them over HTTP.
    """

    def __init__(self, service_name: str, port: int = 5003) -> None:
        """Initialize the ServiceServer."""
        self.service_name = service_name
        self.port = port
        self._handlers: dict[str, Callable] = {}
        self._server: HTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._running = False

    def register(self, method: str,
                 handler: Callable[[dict], dict]) -> None:
        """Register a method handler.

        Args:
            method: RPC method name.
            handler: Function that takes a dict and returns a dict.
        """
        self._handlers[method] = handler
        log.debug("Registered handler: %s.%s", self.service_name, method)

    def start(self, background: bool = True) -> None:
        """Start the RPC server.

        Args:
            background: If True, run in a daemon thread.
        """
        factory = _make_handler_factory(self.service_name, self._handlers)
        self._server = HTTPServer(("0.0.0.0", self.port), factory)
        # If port 0 was requested, capture the OS-assigned port so callers
        # (notably tests) can discover the real bound port and avoid collisions.
        self.port = self._server.server_address[1]
        self._running = True

        if background:
            self._thread = threading.Thread(
                target=self._server.serve_forever,
                daemon=True,
                name=f"rpc-{self.service_name}",
            )
            self._thread.start()
            log.info("RPC server %s started on :%d (background)",
                     self.service_name, self.port)
        else:
            log.info("RPC server %s starting on :%d",
                     self.service_name, self.port)
            self._server.serve_forever()

    def stop(self) -> None:
        """Stop the RPC server."""
        if self._server:
            self._server.shutdown()
            self._running = False
            log.info("RPC server %s stopped", self.service_name)

    @property
    def is_running(self) -> bool:
        """Return whether the RPC server is currently running."""
        return self._running


def _make_handler_factory(service_name: str,
                          handlers: dict[str, Callable]):
    """Create an HTTP request handler class with bound handlers."""

    class _RPCHandler(BaseHTTPRequestHandler):
        """HTTP request handler for service calls."""

        def do_POST(self) -> None:  # noqa: N802
            """Handle incoming POST requests for RPC method dispatch."""
            # Expected path: /rpc/{service_name}/{method}
            parts = self.path.strip("/").split("/")
            if len(parts) >= 3 and parts[0] == "rpc":
                method = parts[2]
            elif len(parts) >= 2:
                method = parts[1]
            else:
                method = parts[-1] if parts else ""

            handler = handlers.get(method)
            if handler is None:
                self.send_error(404, f"Unknown method: {method}")
                return

            try:
                content_length = int(self.headers.get("Content-Length", 0))
                body = self.rfile.read(content_length)
                payload = json.loads(body) if body else {}

                result = handler(payload)

                response = json.dumps(result).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(response)))
                self.end_headers()
                self.wfile.write(response)

            except Exception as e:
                error_body = json.dumps(
                    {"error": str(e), "method": method}
                ).encode("utf-8")
                self.send_response(500)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(error_body)))
                self.end_headers()
                self.wfile.write(error_body)

        def log_message(self, format: str, *args) -> None:  # noqa: A002
            """Suppress default HTTP request logging."""
            pass

    return _RPCHandler


# ---------------------------------------------------------------------------
# Service discovery helper
# ---------------------------------------------------------------------------

class ServiceDirectory:
    """Simple service discovery via environment variables.

    Each service endpoint is configured via SF_{SERVICE}_ENDPOINT env var.
    """

    # Default ports for each service
    DEFAULTS = {
        "scanner": "localhost:5003",
        "api": "localhost:8001",
        "webui": "localhost:5001",
        "data": "localhost:5004",
    }

    @classmethod
    def get_endpoint(cls, service_name: str) -> str:
        """Get the endpoint for a service.

        Checks SF_{SERVICE}_ENDPOINT env var first, then falls back
        to defaults.
        """
        import os
        env_key = f"SF_{service_name.upper()}_ENDPOINT"
        return os.environ.get(env_key, cls.DEFAULTS.get(service_name, ""))

    @classmethod
    def get_client(cls, service_name: str,
                   timeout: float = 30.0) -> ServiceClient:
        """Create a ServiceClient for the named service."""
        endpoint = cls.get_endpoint(service_name)
        if not endpoint:
            raise ServiceCallError(
                f"No endpoint configured for service: {service_name}")
        return ServiceClient(service_name, endpoint, timeout=timeout)
