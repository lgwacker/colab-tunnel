#!/usr/bin/env python3
"""MCP stdio server and CLI bridge for the Colab Tunnel phone HTTP API.

Pure Python 3.11+ standard library only. Bridges newline-delimited MCP
JSON-RPC 2.0 over stdio to the phone's loopback HTTP API (default port
49380, or COLAB_PHONE_PORT / --port).
"""

from __future__ import annotations

import argparse
import base64
import http.client
import json
import os
import sys
import urllib.parse
from dataclasses import dataclass
from typing import Any, Callable, TextIO

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 49380
PORT_ENV_VAR = "COLAB_PHONE_PORT"
HTTP_TIMEOUT_SECONDS = 45.0
BATCH_HTTP_TIMEOUT_SECONDS = 90.0
SERVER_NAME = "colab-phone"
SERVER_VERSION = "0.3.2"
DEFAULT_PROTOCOL_VERSION = "2024-11-05"
MAX_BODY_SNIPPET = 300

ERROR_GUIDANCE: dict[str, str] = {
    "DISARMED": (
        "Remote control is disarmed. Arm remote control via the Colab Tunnel "
        "Quick Settings Tile or the app, then retry."
    ),
    "BLOCKED_SENSITIVE_APP": (
        "Blocked by the Tier 3 Zero-Trust policy: this sensitive app or screen "
        "cannot be controlled."
    ),
    "USER_DENIED": (
        "The user denied the Tier 2 confirmation prompt on the phone; the action "
        "was not executed."
    ),
    "APPROVAL_TIMEOUT": (
        "The Tier 2 confirmation prompt timed out (30s) on the phone; the action "
        "was not executed."
    ),
    "BODY_TOO_LARGE": "The request payload exceeded the phone API size limit.",
    "ACCESSIBILITY_UNAVAILABLE": (
        "The Android Accessibility Service is not enabled on the phone; enable it "
        "in Android Settings > Accessibility > Colab Tunnel."
    ),
    "WINDOW_NOT_FOUND": (
        "No accessibility window matched the requested window_package. Call "
        "phone_ui_tree without window_package (or phone_status) to inspect the "
        "available windows/packages, then retry with the correct package."
    ),
    "NODE_NOT_FOUND": (
        "No accessibility node matched the requested selector. Call "
        "phone_ui_tree to inspect the current screen's node ids, view_ids, "
        "text, content descriptions, and bounds, then retry with a selector "
        "that matches."
    ),
    "WAIT_TIMEOUT": (
        "Timed out waiting for the requested screen condition. Verify the "
        "expected text, view_id, or package with phone_ui_tree, then retry "
        "with a larger timeout_ms if the screen is just slow to appear."
    ),
}


class PhoneConnectionError(Exception):
    """The phone HTTP API could not be reached (tunnel down, standby, timeout)."""

    code = "TUNNEL_UNREACHABLE"

    def __init__(self, host: str, port: int, detail: str) -> None:
        self.host = host
        self.port = port
        self.detail = detail
        super().__init__(self.message)

    @property
    def message(self) -> str:
        return (
            f"Phone tunnel is disconnected or in standby: cannot reach the phone "
            f"API at {self.host}:{self.port} ({self.detail}). Connect or wake the "
            f"Colab Tunnel app on the phone and retry."
        )


class PhoneAPIError(Exception):
    """Structured error returned by the phone HTTP API (or an invalid response)."""

    def __init__(self, code: str, message: str, http_status: int | None = None) -> None:
        self.code = code
        self.message = message
        self.http_status = http_status
        super().__init__(message)


@dataclass
class HttpResponse:
    status: int
    reason: str
    content_type: str
    body: bytes


# Retry exactly once when a kept-alive connection turns out to be dead.
_RETRYABLE_EXCEPTIONS: tuple[type[BaseException], ...] = (
    http.client.RemoteDisconnected,
    BrokenPipeError,
    ConnectionResetError,
    ConnectionAbortedError,
    http.client.CannotSendRequest,
)


class PhoneClient:
    """Persistent HTTP/1.1 keep-alive client for the phone loopback API."""

    def __init__(
        self,
        port: int = DEFAULT_PORT,
        host: str = DEFAULT_HOST,
        timeout: float = HTTP_TIMEOUT_SECONDS,
    ) -> None:
        self.host = host
        self.port = int(port)
        self.timeout = float(timeout)
        self._conn: http.client.HTTPConnection | None = None

    def _ensure_connection(self) -> http.client.HTTPConnection:
        if self._conn is None:
            self._conn = http.client.HTTPConnection(
                self.host, self.port, timeout=self.timeout
            )
        return self._conn

    def close(self) -> None:
        conn, self._conn = self._conn, None
        if conn is not None:
            try:
                conn.close()
            except Exception:  # pragma: no cover - defensive socket cleanup
                pass

    def _connection_detail(
        self, exc: BaseException, timeout: float | None = None
    ) -> str:
        effective_timeout = self.timeout if timeout is None else float(timeout)
        if isinstance(exc, TimeoutError):
            return f"timed out after {effective_timeout:g}s"
        if isinstance(exc, ConnectionRefusedError):
            return "connection refused"
        detail = getattr(exc, "strerror", None) or str(exc).strip()
        if not detail:
            detail = type(exc).__name__
        return detail

    def _apply_connection_timeout(self, timeout: float) -> None:
        conn = self._conn
        if conn is None:
            return
        conn.timeout = timeout
        if conn.sock is not None:
            conn.sock.settimeout(timeout)

    def request(
        self,
        method: str,
        path: str,
        json_body: dict[str, Any] | None = None,
        timeout: float | None = None,
    ) -> HttpResponse:
        body: bytes | None = None
        headers = {
            "Accept": "application/json, image/jpeg, */*",
            "Connection": "keep-alive",
        }
        if json_body is not None:
            body = json.dumps(json_body, ensure_ascii=False).encode("utf-8")
            headers["Content-Type"] = "application/json"

        override_timeout = timeout is not None
        effective_timeout = float(timeout) if override_timeout else self.timeout
        original_timeout = self.timeout
        if override_timeout:
            self.timeout = effective_timeout
            self._apply_connection_timeout(effective_timeout)

        try:
            for attempt in range(2):
                conn = self._ensure_connection()
                if override_timeout:
                    # Re-apply after reconnects or connection creation.
                    conn.timeout = effective_timeout
                    if conn.sock is not None:
                        conn.sock.settimeout(effective_timeout)
                try:
                    conn.request(method, path, body=body, headers=headers)
                    response = conn.getresponse()
                    data = response.read()
                    result = HttpResponse(
                        status=response.status,
                        reason=response.reason or "",
                        content_type=response.getheader("Content-Type") or "",
                        body=data,
                    )
                    if response.will_close:
                        self.close()
                    return result
                except _RETRYABLE_EXCEPTIONS as exc:
                    self.close()
                    if attempt == 0:
                        continue
                    raise PhoneConnectionError(
                        self.host,
                        self.port,
                        f"connection closed by peer ({type(exc).__name__})",
                    ) from exc
                except (OSError, http.client.HTTPException) as exc:
                    self.close()
                    raise PhoneConnectionError(
                        self.host,
                        self.port,
                        self._connection_detail(exc, effective_timeout),
                    ) from exc

            # Unreachable: the loop either returns or raises on attempt 1.
            raise PhoneConnectionError(self.host, self.port, "request failed")
        finally:
            if override_timeout:
                self.timeout = original_timeout
                conn = self._conn
                if conn is not None:
                    conn.timeout = original_timeout
                    if conn.sock is not None:
                        try:
                            conn.sock.settimeout(original_timeout)
                        except OSError:  # pragma: no cover - defensive cleanup
                            pass


def text_result(text: str) -> dict[str, Any]:
    return {"content": [{"type": "text", "text": text}], "isError": False}


def error_result(
    code: str, message: str, http_status: int | None = None
) -> dict[str, Any]:
    prefix = f"{code} (HTTP {http_status})" if http_status is not None else code
    return {
        "content": [{"type": "text", "text": f"{prefix}: {message}"}],
        "isError": True,
    }


def pretty_json(data: Any) -> str:
    return json.dumps(data, ensure_ascii=False, indent=2)


def _error_from_http_response(response: HttpResponse) -> PhoneAPIError:
    code = "HTTP_ERROR"
    server_message: str | None = None
    raw_text = response.body.decode("utf-8", errors="replace").strip()
    if raw_text:
        try:
            parsed = json.loads(raw_text)
        except json.JSONDecodeError:
            parsed = None
        if isinstance(parsed, dict):
            raw_code = parsed.get("code")
            if isinstance(raw_code, str) and raw_code.strip():
                code = raw_code.strip()
            raw_error = parsed.get("error")
            if isinstance(raw_error, str) and raw_error.strip():
                server_message = raw_error.strip()

    guidance = ERROR_GUIDANCE.get(code)
    if guidance is not None:
        message = guidance
        if server_message and server_message.casefold() not in message.casefold():
            message = f"{message} (phone reported: {server_message})"
    elif server_message:
        message = f"The phone API rejected the request: {server_message}"
    else:
        message = f"The phone API returned an unexpected HTTP {response.status} response."
        snippet = raw_text[:MAX_BODY_SNIPPET]
        if snippet:
            message = f"{message} Body: {snippet}"
    return PhoneAPIError(code, message, http_status=response.status)


def _parse_json_body(response: HttpResponse) -> Any:
    if not response.body or not response.body.strip():
        return {}
    text = response.body.decode("utf-8", errors="replace")
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        snippet = text.strip()[:MAX_BODY_SNIPPET]
        raise PhoneAPIError(
            "INVALID_RESPONSE",
            f"The phone API returned invalid JSON ({exc.msg}). Body: {snippet}",
        ) from exc


def _schema(
    properties: dict[str, Any] | None = None, required: list[str] | None = None
) -> dict[str, Any]:
    schema: dict[str, Any] = {
        "type": "object",
        "properties": properties or {},
        "additionalProperties": False,
    }
    if required:
        schema["required"] = list(required)
    return schema


TOOLS: list[dict[str, Any]] = [
    {
        "name": "phone_status",
        "description": (
            "Get remote-control status of the phone: armed/disarmed state, "
            "remaining arm time, accessibility connection, Tier 2 confirmation "
            "policy, foreground package/blocked state, and Android API level."
        ),
        "inputSchema": _schema(),
    },
    {
        "name": "phone_ui_tree",
        "description": (
            "Read the pruned Android accessibility tree of the current screen "
            "(package, window title, node count, truncation flag, and nodes with "
            "ids, text, and bounds). Optionally target a specific window by "
            "window_package."
        ),
        "inputSchema": _schema(
            {
                "window_package": {
                    "type": "string",
                    "description": (
                        "Optional Android package name whose window should be "
                        "inspected instead of the active window."
                    ),
                },
            }
        ),
    },
    {
        "name": "phone_screenshot",
        "description": (
            "Capture the current phone screen as a JPEG image. Returns an MCP "
            "image content block containing base64 JPEG bytes."
        ),
        "inputSchema": _schema(),
    },
    {
        "name": "phone_click",
        "description": (
            "Tap (or long-click) a UI element by accessibility node id, by a "
            "semantic selector (view_id, text, text_contains, content_desc, "
            "and optional index), or tap screen coordinates x/y in pixels."
        ),
        "inputSchema": _schema(
            {
                "id": {
                    "type": "string",
                    "description": "Accessibility node id from phone_ui_tree.",
                },
                "x": {
                    "type": "integer",
                    "description": "Horizontal screen coordinate in pixels.",
                },
                "y": {
                    "type": "integer",
                    "description": "Vertical screen coordinate in pixels.",
                },
                "long_click": {
                    "type": "boolean",
                    "description": "If true, perform a long-press instead of a tap.",
                },
                "window_package": {
                    "type": "string",
                    "description": (
                        "Optional Android package name of the window to target."
                    ),
                },
                "view_id": {
                    "type": "string",
                    "description": (
                        "Optional Android resource-id/view id selector for the "
                        "target node."
                    ),
                },
                "text": {
                    "type": "string",
                    "description": "Optional exact text selector for the target node.",
                },
                "text_contains": {
                    "type": "string",
                    "description": (
                        "Optional substring selector matched against node text."
                    ),
                },
                "content_desc": {
                    "type": "string",
                    "description": (
                        "Optional content description selector for the target node."
                    ),
                },
                "index": {
                    "type": "integer",
                    "minimum": 0,
                    "description": (
                        "Optional zero-based index when multiple nodes match the "
                        "selector."
                    ),
                },
            }
        ),
    },
    {
        "name": "phone_type",
        "description": (
            "Type text into the focused field or the UI element identified by "
            "id or a semantic selector (view_id, target_text, text_contains, "
            "content_desc, and optional index). Optionally clear the field "
            "first and submit."
        ),
        "inputSchema": _schema(
            {
                "text": {"type": "string", "description": "Text to type."},
                "id": {
                    "type": "string",
                    "description": "Optional accessibility node id of the target field.",
                },
                "clear_first": {
                    "type": "boolean",
                    "description": "Clear existing field text before typing.",
                },
                "submit": {
                    "type": "boolean",
                    "description": "Submit/enter after typing.",
                },
                "window_package": {
                    "type": "string",
                    "description": (
                        "Optional Android package name of the window to target."
                    ),
                },
                "view_id": {
                    "type": "string",
                    "description": (
                        "Optional Android resource-id/view id selector for the "
                        "target field."
                    ),
                },
                "target_text": {
                    "type": "string",
                    "description": (
                        "Optional exact text of the target node used to locate "
                        "the field; 'text' remains the text to type."
                    ),
                },
                "text_contains": {
                    "type": "string",
                    "description": (
                        "Optional substring selector matched against target node "
                        "text to locate the field."
                    ),
                },
                "content_desc": {
                    "type": "string",
                    "description": (
                        "Optional content description selector for the target field."
                    ),
                },
                "index": {
                    "type": "integer",
                    "minimum": 0,
                    "description": (
                        "Optional zero-based index when multiple nodes match the "
                        "selector."
                    ),
                },
            },
            required=["text"],
        ),
    },
    {
        "name": "phone_swipe",
        "description": (
            "Swipe in a direction, on a node id, or between two screen "
            "coordinates."
        ),
        "inputSchema": _schema(
            {
                "direction": {
                    "type": "string",
                    "enum": ["up", "down", "left", "right"],
                    "description": "Swipe direction.",
                },
                "id": {
                    "type": "string",
                    "description": "Optional accessibility node id to swipe on.",
                },
                "x1": {"type": "integer", "description": "Start X coordinate in pixels."},
                "y1": {"type": "integer", "description": "Start Y coordinate in pixels."},
                "x2": {"type": "integer", "description": "End X coordinate in pixels."},
                "y2": {"type": "integer", "description": "End Y coordinate in pixels."},
                "duration_ms": {
                    "type": "integer",
                    "description": "Swipe duration in milliseconds.",
                },
                "window_package": {
                    "type": "string",
                    "description": (
                        "Optional Android package name of the window to target."
                    ),
                },
            }
        ),
    },
    {
        "name": "phone_key",
        "description": (
            "Press an Android system key: back, home, recents, notifications, or "
            "quick_settings."
        ),
        "inputSchema": _schema(
            {
                "key": {
                    "type": "string",
                    "enum": [
                        "back",
                        "home",
                        "recents",
                        "notifications",
                        "quick_settings",
                    ],
                    "description": "System key to press.",
                }
            },
            required=["key"],
        ),
    },
    {
        "name": "phone_open_app",
        "description": "Open an app by package name, search query, or URL.",
        "inputSchema": _schema(
            {
                "package": {
                    "type": "string",
                    "description": "Android package name to launch.",
                },
                "query": {
                    "type": "string",
                    "description": "Search query to open in the default handler.",
                },
                "url": {
                    "type": "string",
                    "description": "URL to open in the browser.",
                },
                "mode": {
                    "type": "string",
                    "enum": ["popup", "fullscreen"],
                    "description": (
                        "Window mode to open the app in: popup (floating/split "
                        "window) or fullscreen."
                    ),
                },
            }
        ),
    },
    {
        "name": "phone_list_apps",
        "description": (
            "List installed apps (name, package, blocked). Optionally filter "
            "case-insensitively by app name or package."
        ),
        "inputSchema": _schema(
            {
                "query": {
                    "type": "string",
                    "description": (
                        "Optional case-insensitive substring filter on app name "
                        "or package."
                    ),
                }
            }
        ),
    },
    {
        "name": "phone_media",
        "description": (
            "Control media playback or volume: play_pause, next, prev, "
            "volume_up, volume_down, or volume_set with level 0-100."
        ),
        "inputSchema": _schema(
            {
                "action": {
                    "type": "string",
                    "enum": [
                        "play_pause",
                        "next",
                        "prev",
                        "volume_up",
                        "volume_down",
                        "volume_set",
                    ],
                    "description": "Media or volume action.",
                },
                "level": {
                    "type": "integer",
                    "minimum": 0,
                    "maximum": 100,
                    "description": "Volume level 0-100 (used with volume_set).",
                },
            },
            required=["action"],
        ),
    },
    {
        "name": "phone_clipboard",
        "description": (
            "Read or write the phone clipboard. action='get' (default) reads; "
            "action='set' with text writes. Providing text without action also "
            "writes."
        ),
        "inputSchema": _schema(
            {
                "action": {
                    "type": "string",
                    "enum": ["get", "set"],
                    "description": (
                        "Clipboard operation; defaults to get unless text is provided."
                    ),
                },
                "text": {
                    "type": "string",
                    "description": "Text to place on the clipboard when setting.",
                },
            }
        ),
    },
    {
        "name": "phone_done",
        "description": (
            "Mark the current phone task as finished, optionally restoring the "
            "previous app/window and showing a message to the user."
        ),
        "inputSchema": _schema(
            {
                "message": {
                    "type": "string",
                    "description": "Optional message to show the user when done.",
                },
                "return_to_package": {
                    "type": "string",
                    "description": (
                        "Optional Android package name to return to after finishing."
                    ),
                },
            }
        ),
    },
    {
        "name": "phone_run",
        "description": (
            "Run a multi-step phone automation batch in one request "
            "(POST /v1/batch). Each step runs in order and the response includes "
            "per-step results, completed_steps, failed_step, and optionally the "
            "final UI tree."
        ),
        "inputSchema": _schema(
            {
                "steps": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": 25,
                    "items": {"type": "object"},
                    "description": (
                        "Ordered list of 1-25 step objects. Each step requires an "
                        "'action' string; supported actions: open_app, wait_for, "
                        "click, type, swipe, key, media, clipboard_set, done, "
                        "ui_tree, sleep. Steps may use semantic selector fields: "
                        "id, view_id, text, target_text, text_contains, "
                        "content_desc, and index (zero-based match index). Steps "
                        "may also include window_package, timeout_ms (wait_for "
                        "timeout in milliseconds), and ms (sleep duration in "
                        "milliseconds)."
                    ),
                },
                "window_package": {
                    "type": "string",
                    "description": (
                        "Optional Android package name to target for steps that "
                        "do not set their own window_package."
                    ),
                },
                "return_ui_tree": {
                    "type": "boolean",
                    "description": (
                        "If true (default), include the final ui_tree in the "
                        "batch response."
                    ),
                },
                "stop_on_error": {
                    "type": "boolean",
                    "description": (
                        "If true (default), stop the batch on the first failing "
                        "step; if false, continue with remaining steps."
                    ),
                },
            },
            required=["steps"],
        ),
    },
]

TOOL_BY_NAME: dict[str, dict[str, Any]] = {tool["name"]: tool for tool in TOOLS}


def prepare_arguments(
    tool_name: str, arguments: dict[str, Any]
) -> tuple[dict[str, Any] | None, str | None]:
    schema = TOOL_BY_NAME[tool_name]["inputSchema"]
    properties: dict[str, Any] = schema.get("properties", {})

    unknown = sorted(key for key in arguments if key not in properties)
    if unknown:
        return None, f"Unknown argument(s) for {tool_name}: {', '.join(unknown)}."

    missing = [key for key in schema.get("required", []) if key not in arguments]
    if missing:
        return None, f"Missing required argument(s) for {tool_name}: {', '.join(missing)}."

    clean: dict[str, Any] = {}
    for key, value in arguments.items():
        spec = properties[key]
        expected_type = spec.get("type")
        if expected_type == "string":
            if not isinstance(value, str):
                return None, f"Argument '{key}' for {tool_name} must be a string."
        elif expected_type == "boolean":
            if not isinstance(value, bool):
                return None, f"Argument '{key}' for {tool_name} must be a boolean."
        elif expected_type == "integer":
            if isinstance(value, bool):
                return None, f"Argument '{key}' for {tool_name} must be an integer."
            if isinstance(value, float) and value.is_integer():
                value = int(value)
            elif not isinstance(value, int):
                return None, f"Argument '{key}' for {tool_name} must be an integer."
        elif expected_type == "array":
            if not isinstance(value, list):
                return None, f"Argument '{key}' for {tool_name} must be an array."
            min_items = spec.get("minItems")
            if isinstance(min_items, int) and len(value) < min_items:
                return (
                    None,
                    f"Argument '{key}' for {tool_name} must contain at least "
                    f"{min_items} item(s).",
                )
            max_items = spec.get("maxItems")
            if isinstance(max_items, int) and len(value) > max_items:
                return (
                    None,
                    f"Argument '{key}' for {tool_name} must contain at most "
                    f"{max_items} item(s).",
                )
            items_spec = spec.get("items")
            if isinstance(items_spec, dict) and items_spec.get("type") == "object":
                for position, item in enumerate(value):
                    if not isinstance(item, dict):
                        return (
                            None,
                            f"Argument '{key}[{position}]' for {tool_name} must "
                            f"be an object.",
                        )

        if "enum" in spec and value not in spec["enum"]:
            allowed = ", ".join(str(item) for item in spec["enum"])
            return None, f"Argument '{key}' for {tool_name} must be one of: {allowed}."

        if isinstance(value, int) and not isinstance(value, bool):
            if "minimum" in spec and value < spec["minimum"]:
                return (
                    None,
                    f"Argument '{key}' for {tool_name} must be >= {spec['minimum']}.",
                )
            if "maximum" in spec and value > spec["maximum"]:
                return (
                    None,
                    f"Argument '{key}' for {tool_name} must be <= {spec['maximum']}.",
                )

        clean[key] = value
    return clean, None


ToolHandler = Callable[[dict[str, Any]], dict[str, Any]]


class PhoneMCPServer:
    """MCP JSON-RPC dispatcher backed by a persistent PhoneClient."""

    def __init__(
        self,
        port: int = DEFAULT_PORT,
        host: str = DEFAULT_HOST,
        timeout: float = HTTP_TIMEOUT_SECONDS,
    ) -> None:
        self.host = host
        self.port = int(port)
        self.client = PhoneClient(self.port, host=self.host, timeout=timeout)
        self._tool_handlers: dict[str, ToolHandler] = {
            "phone_status": self._tool_status,
            "phone_ui_tree": self._tool_ui_tree,
            "phone_screenshot": self._tool_screenshot,
            "phone_click": self._tool_click,
            "phone_type": self._tool_type,
            "phone_swipe": self._tool_swipe,
            "phone_key": self._tool_key,
            "phone_open_app": self._tool_open_app,
            "phone_list_apps": self._tool_list_apps,
            "phone_media": self._tool_media,
            "phone_clipboard": self._tool_clipboard,
            "phone_done": self._tool_done,
            "phone_run": self._tool_run,
        }

    def close(self) -> None:
        self.client.close()

    # ----- low-level HTTP helpers -----

    def _http(
        self, method: str, path: str, body: dict[str, Any] | None = None
    ) -> HttpResponse:
        response = self.client.request(method, path, body)
        if not 200 <= response.status < 300:
            raise _error_from_http_response(response)
        return response

    def _json_tool(
        self, method: str, path: str, body: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        response = self._http(method, path, body)
        return text_result(pretty_json(_parse_json_body(response)))

    # ----- tool handlers -----

    def _tool_status(self, args: dict[str, Any]) -> dict[str, Any]:
        return self._json_tool("GET", "/v1/status")

    def _tool_ui_tree(self, args: dict[str, Any]) -> dict[str, Any]:
        path = "/v1/ui-tree"
        window_package = args.get("window_package")
        if isinstance(window_package, str):
            stripped = window_package.strip()
            if stripped:
                query = urllib.parse.urlencode({"window_package": stripped})
                path = f"/v1/ui-tree?{query}"
        return self._json_tool("GET", path)

    def _tool_screenshot(self, args: dict[str, Any]) -> dict[str, Any]:
        response = self._http("GET", "/v1/screenshot")
        encoded = base64.b64encode(response.body).decode("ascii")
        return {
            "content": [
                {"type": "image", "data": encoded, "mimeType": "image/jpeg"}
            ],
            "isError": False,
        }

    def _tool_click(self, args: dict[str, Any]) -> dict[str, Any]:
        return self._json_tool("POST", "/v1/click", dict(args))

    def _tool_type(self, args: dict[str, Any]) -> dict[str, Any]:
        return self._json_tool("POST", "/v1/type", dict(args))

    def _tool_swipe(self, args: dict[str, Any]) -> dict[str, Any]:
        return self._json_tool("POST", "/v1/swipe", dict(args))

    def _tool_key(self, args: dict[str, Any]) -> dict[str, Any]:
        return self._json_tool("POST", "/v1/key", dict(args))

    def _tool_open_app(self, args: dict[str, Any]) -> dict[str, Any]:
        return self._json_tool("POST", "/v1/open-app", dict(args))

    def _tool_list_apps(self, args: dict[str, Any]) -> dict[str, Any]:
        response = self._http("GET", "/v1/apps")
        data = _parse_json_body(response)
        if not isinstance(data, dict) or not isinstance(data.get("apps"), list):
            raise PhoneAPIError(
                "INVALID_RESPONSE",
                "The phone API returned an unexpected /v1/apps payload "
                "(missing 'apps' list).",
            )
        raw_apps = data["apps"]
        apps = [app for app in raw_apps if isinstance(app, dict)]
        query = args.get("query")
        if isinstance(query, str) and query.strip():
            needle = query.strip().casefold()
            apps = [
                app
                for app in apps
                if needle in str(app.get("name", "")).casefold()
                or needle in str(app.get("package", "")).casefold()
            ]
        payload: dict[str, Any] = {
            "apps": apps,
            "count": len(apps),
            "total": len(raw_apps),
        }
        if query is not None:
            payload["query"] = query
        return text_result(pretty_json(payload))

    def _tool_media(self, args: dict[str, Any]) -> dict[str, Any]:
        return self._json_tool("POST", "/v1/media", dict(args))

    def _tool_clipboard(self, args: dict[str, Any]) -> dict[str, Any]:
        action = args.get("action")
        text = args.get("text")
        if action == "set" or (action is None and "text" in args):
            if not isinstance(text, str):
                return error_result(
                    "INVALID_ARGUMENTS",
                    "Argument 'text' (string) is required when setting the clipboard.",
                )
            return self._json_tool("POST", "/v1/clipboard", {"text": text})
        return self._json_tool("GET", "/v1/clipboard")

    def _tool_done(self, args: dict[str, Any]) -> dict[str, Any]:
        return self._json_tool("POST", "/v1/done", dict(args))

    def _tool_run(self, args: dict[str, Any]) -> dict[str, Any]:
        response = self.client.request(
            "POST",
            "/v1/batch",
            dict(args),
            timeout=BATCH_HTTP_TIMEOUT_SECONDS,
        )
        if 200 <= response.status < 300:
            return text_result(pretty_json(_parse_json_body(response)))

        error = _error_from_http_response(response)
        parsed: Any = None
        if response.body and response.body.strip():
            try:
                parsed = json.loads(response.body.decode("utf-8", errors="replace"))
            except json.JSONDecodeError:
                parsed = None
        if isinstance(parsed, dict) and "results" in parsed:
            result = error_result(
                error.code, error.message, http_status=error.http_status
            )
            result["content"][0]["text"] += "\n\n" + pretty_json(parsed)
            return result
        raise error

    # ----- MCP tool dispatch -----

    def call_tool(self, name: str, arguments: Any) -> dict[str, Any]:
        if not isinstance(name, str) or not name:
            return error_result(
                "INVALID_ARGUMENTS", "Tool name must be a non-empty string."
            )
        handler = self._tool_handlers.get(name)
        if handler is None:
            available = ", ".join(tool["name"] for tool in TOOLS)
            return error_result(
                "UNKNOWN_TOOL", f"Unknown tool: {name}. Available tools: {available}."
            )
        if arguments is None:
            arguments = {}
        if not isinstance(arguments, dict):
            return error_result(
                "INVALID_ARGUMENTS", "Tool arguments must be a JSON object."
            )
        clean, validation_error = prepare_arguments(name, arguments)
        if validation_error is not None or clean is None:
            return error_result("INVALID_ARGUMENTS", validation_error or "Invalid arguments.")
        try:
            return handler(clean)
        except PhoneConnectionError as exc:
            return error_result(exc.code, exc.message)
        except PhoneAPIError as exc:
            return error_result(exc.code, exc.message, http_status=exc.http_status)
        except Exception as exc:  # never crash the stdio server
            return error_result(
                "INTERNAL_ERROR",
                f"Unexpected error while running {name}: {type(exc).__name__}: {exc}",
            )

    # ----- JSON-RPC 2.0 / MCP -----

    @staticmethod
    def _error_response(request_id: Any, code: int, message: str) -> dict[str, Any]:
        return {
            "jsonrpc": "2.0",
            "id": request_id,
            "error": {"code": code, "message": message},
        }

    @staticmethod
    def _handle_initialize(params: Any) -> dict[str, Any]:
        version = DEFAULT_PROTOCOL_VERSION
        if isinstance(params, dict):
            requested = params.get("protocolVersion")
            if isinstance(requested, str) and requested:
                version = requested
        return {
            "protocolVersion": version,
            "capabilities": {"tools": {}},
            "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
        }

    def _handle_tools_call(self, request_id: Any, params: Any) -> dict[str, Any]:
        if not isinstance(params, dict):
            return self._error_response(
                request_id,
                -32602,
                "Invalid params: expected an object with 'name' and optional 'arguments'.",
            )
        name = params.get("name")
        if not isinstance(name, str) or not name:
            return self._error_response(
                request_id, -32602, "Invalid params: 'name' must be a non-empty string."
            )
        arguments = params.get("arguments")
        if arguments is None:
            arguments = {}
        if not isinstance(arguments, dict):
            return self._error_response(
                request_id, -32602, "Invalid params: 'arguments' must be a JSON object."
            )
        result = self.call_tool(name, arguments)
        return {"jsonrpc": "2.0", "id": request_id, "result": result}

    def handle_message(self, message: Any) -> dict[str, Any] | None:
        if not isinstance(message, dict):
            return self._error_response(
                None, -32600, "Invalid Request: expected a JSON object."
            )
        has_id = "id" in message
        request_id = message.get("id")
        method = message.get("method")
        if not isinstance(method, str) or not method:
            if has_id:
                return self._error_response(
                    request_id, -32600, "Invalid Request: missing or invalid 'method'."
                )
            return None
        # Notifications (and notifications/initialized) never get a response.
        if not has_id or method.startswith("notifications/"):
            return None
        params = message.get("params")
        try:
            if method == "initialize":
                result = self._handle_initialize(params)
            elif method == "ping":
                result = {}
            elif method == "tools/list":
                result = {"tools": TOOLS}
            elif method == "tools/call":
                return self._handle_tools_call(request_id, params)
            else:
                return self._error_response(
                    request_id, -32601, f"Method not found: {method}"
                )
        except Exception as exc:  # pragma: no cover - defensive guard
            return self._error_response(
                request_id,
                -32603,
                f"Internal error: {type(exc).__name__}: {exc}",
            )
        return {"jsonrpc": "2.0", "id": request_id, "result": result}

    def handle_line(self, line: str) -> dict[str, Any] | None:
        stripped = line.strip()
        if not stripped:
            return None
        try:
            message = json.loads(stripped)
        except json.JSONDecodeError as exc:
            return self._error_response(None, -32700, f"Parse error: {exc.msg}")
        return self.handle_message(message)

    def serve_stdio(
        self, stdin: TextIO | None = None, stdout: TextIO | None = None
    ) -> None:
        input_stream = stdin if stdin is not None else sys.stdin
        output_stream = stdout if stdout is not None else sys.stdout
        while True:
            line = input_stream.readline()
            if not line:
                break
            try:
                response = self.handle_line(line)
            except Exception as exc:  # pragma: no cover - defensive guard
                response = self._error_response(
                    None,
                    -32603,
                    f"Internal error: {type(exc).__name__}: {exc}",
                )
            if response is None:
                continue
            try:
                payload = json.dumps(
                    response, ensure_ascii=False, separators=(",", ":")
                )
            except (TypeError, ValueError) as exc:  # pragma: no cover - defensive
                payload = json.dumps(
                    self._error_response(
                        response.get("id"),
                        -32603,
                        f"Failed to serialize response: {exc}",
                    )
                )
            output_stream.write(payload + "\n")
            output_stream.flush()


def parse_port(value: Any) -> int:
    try:
        port = int(value)
    except (TypeError, ValueError):
        raise ValueError(
            f"Invalid port {value!r}: must be an integer between 1 and 65535."
        ) from None
    if not 1 <= port <= 65535:
        raise ValueError(f"Invalid port {port}: must be between 1 and 65535.")
    return port


def resolve_port(cli_port: int | None = None) -> int:
    if cli_port is not None:
        return parse_port(cli_port)
    env_value = os.environ.get(PORT_ENV_VAR)
    if env_value is not None and env_value.strip() != "":
        return parse_port(env_value.strip())
    return DEFAULT_PORT


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="colab_phone_mcp.py",
        description=(
            "MCP stdio server for the Colab Tunnel phone HTTP API. Use --cli "
            "TOOL [JSON_ARGS] for direct terminal debugging, or the 'run' "
            "subcommand to execute a phone_run batch from JSON."
        ),
    )
    parser.add_argument(
        "--port",
        type=int,
        default=None,
        help=(
            f"Phone HTTP API port on {DEFAULT_HOST} (overrides "
            f"{PORT_ENV_VAR}; default {DEFAULT_PORT})."
        ),
    )
    parser.add_argument(
        "--cli",
        nargs="+",
        metavar="ARG",
        default=None,
        help=(
            "Direct CLI mode: --cli <tool_name> [json_args]. Prints the MCP "
            "tool result as JSON and exits non-zero on isError."
        ),
    )
    subparsers = parser.add_subparsers(dest="command")
    run_parser = subparsers.add_parser(
        "run",
        help="Execute a phone_run batch from JSON and print the MCP result.",
        description=(
            "Execute a phone_run batch (POST /v1/batch). Accepts a JSON array "
            "of step objects or an object containing 'steps'; reads JSON from "
            "stdin when --steps-json is omitted."
        ),
    )
    run_parser.add_argument(
        "--steps-json",
        default=None,
        metavar="JSON",
        help=(
            "JSON array of step objects or object with 'steps' (defaults to "
            "reading from stdin)."
        ),
    )
    run_parser.add_argument(
        "--window-package",
        default=None,
        metavar="PKG",
        help="Override or add window_package for the batch.",
    )
    run_parser.add_argument(
        "--no-ui-tree",
        action="store_true",
        help="Set return_ui_tree=false to omit the final UI tree.",
    )
    run_parser.add_argument(
        "--continue-on-error",
        action="store_true",
        help="Set stop_on_error=false to continue after a failing step.",
    )
    return parser


def run_cli(server: PhoneMCPServer, cli_args: list[str]) -> int:
    if not cli_args or len(cli_args) > 2:
        print(
            "error: --cli accepts at most two values: <tool_name> [json_args]",
            file=sys.stderr,
        )
        return 2
    tool_name = cli_args[0]
    raw_args = cli_args[1] if len(cli_args) == 2 else "{}"
    try:
        parsed_args = json.loads(raw_args)
    except json.JSONDecodeError as exc:
        print(f"error: invalid JSON for [json_args]: {exc.msg}", file=sys.stderr)
        return 2
    if not isinstance(parsed_args, dict):
        print("error: [json_args] must be a JSON object.", file=sys.stderr)
        return 2
    result = server.call_tool(tool_name, parsed_args)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 1 if result.get("isError") else 0


def run_batch_cli(
    server: PhoneMCPServer,
    steps_json: str | None = None,
    window_package: str | None = None,
    no_ui_tree: bool = False,
    continue_on_error: bool = False,
) -> int:
    raw_json = steps_json if steps_json is not None else sys.stdin.read()
    try:
        parsed = json.loads(raw_json)
    except json.JSONDecodeError as exc:
        print(f"error: invalid JSON for run steps: {exc.msg}", file=sys.stderr)
        return 2

    if isinstance(parsed, list):
        payload: dict[str, Any] = {"steps": parsed}
    elif isinstance(parsed, dict):
        if "steps" not in parsed:
            print(
                "error: run JSON object must contain a 'steps' array.",
                file=sys.stderr,
            )
            return 2
        payload = dict(parsed)
    else:
        print(
            "error: run JSON must be an array of steps or an object with 'steps'.",
            file=sys.stderr,
        )
        return 2

    if window_package is not None:
        payload["window_package"] = window_package
    if no_ui_tree:
        payload["return_ui_tree"] = False
    if continue_on_error:
        payload["stop_on_error"] = False

    result = server.call_tool("phone_run", payload)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 1 if result.get("isError") else 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        port = resolve_port(args.port)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    server = PhoneMCPServer(port)
    try:
        if args.cli is not None:
            return run_cli(server, args.cli)
        if args.command == "run":
            return run_batch_cli(
                server,
                steps_json=args.steps_json,
                window_package=args.window_package,
                no_ui_tree=args.no_ui_tree,
                continue_on_error=args.continue_on_error,
            )
        try:
            if hasattr(sys.stdout, "reconfigure"):
                sys.stdout.reconfigure(encoding="utf-8", newline="\n")
        except Exception:
            pass
        server.serve_stdio()
        return 0
    finally:
        server.close()


if __name__ == "__main__":
    sys.exit(main())
