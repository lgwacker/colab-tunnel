#!/usr/bin/env python3
"""Unit tests for colab_phone_mcp.py against a local mock phone HTTP server."""

from __future__ import annotations

import base64
import http.server
import json
import os
import socket
import subprocess
import sys
import threading
import time
import unittest
import urllib.parse
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
SCRIPT = HERE / "colab_phone_mcp.py"
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import colab_phone_mcp as mod  # noqa: E402

JPEG_BYTES = (
    b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
    b"\xff\xdb\x00C\x00"
    + bytes(range(64))
    + b"\xff\xd9"
)

EXPECTED_TOOL_NAMES = [
    "phone_status",
    "phone_ui_tree",
    "phone_screenshot",
    "phone_click",
    "phone_type",
    "phone_swipe",
    "phone_key",
    "phone_open_app",
    "phone_list_apps",
    "phone_media",
    "phone_clipboard",
    "phone_done",
]


class MockPhoneState:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.requests: list[dict] = []
        self.connection_count = 0
        self.overrides: dict[tuple[str, str], dict] = {}
        self.abort_paths: set[tuple[str, str]] = set()
        self.close_after_paths: set[str] = set()
        self.closed_event = threading.Event()
        self.clipboard = "initial clipboard"
        self.status_payload = {
            "armed": True,
            "remaining_seconds": 120,
            "accessibility_connected": True,
            "require_confirm_tier2": True,
            "disarm_on_lock": False,
            "foreground_package": "com.android.launcher3",
            "foreground_blocked": False,
            "api_level": 35,
        }
        self.ui_tree_payload = {
            "package": "com.example.app",
            "window_title": "Example Screen",
            "node_count": 2,
            "truncated": False,
            "nodes": [
                {"id": "node-1", "text": "Hello", "bounds": [0, 0, 200, 80]},
                {"id": "node-2", "text": "World", "bounds": [0, 80, 200, 160]},
            ],
        }
        self.apps = [
            {"name": "Chrome", "package": "com.android.chrome", "blocked": False},
            {"name": "YouTube", "package": "com.google.android.youtube", "blocked": False},
            {"name": "MyBank", "package": "com.example.finance", "blocked": True},
            {"name": "Settings", "package": "com.android.settings", "blocked": False},
        ]


class MockPhoneHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "MockPhone/1.0"
    sys_version = ""

    def log_message(self, format, *args):  # noqa: A002 - stdlib signature
        pass

    def setup(self) -> None:
        super().setup()
        state = self.server.state
        with state.lock:
            state.connection_count += 1
            self._connection_id = state.connection_count

    def finish(self) -> None:
        try:
            super().finish()
        finally:
            try:
                self.connection.close()
            except OSError:
                pass
            self.server.state.closed_event.set()

    def do_GET(self) -> None:
        self._handle("GET")

    def do_POST(self) -> None:
        self._handle("POST")

    def _send(self, status, body, content_type, extra_headers=None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for key, value in (extra_headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if body:
            self.wfile.write(body)
        self.wfile.flush()

    def _handle(self, method: str) -> None:
        state = self.server.state
        raw_length = self.headers.get("Content-Length")
        length = int(raw_length) if raw_length else 0
        raw_body = self.rfile.read(length) if length > 0 else b""
        parsed_body = None
        if raw_body:
            try:
                parsed_body = json.loads(raw_body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                parsed_body = None
        record = {
            "method": method,
            "path": self.path,
            "raw_body": raw_body,
            "body": parsed_body,
            "content_type": self.headers.get("Content-Type"),
            "connection_id": self._connection_id,
        }
        with state.lock:
            state.requests.append(record)

        if (
            (method, self.path) in state.abort_paths
            or ("*", self.path) in state.abort_paths
        ):
            self.close_connection = True
            try:
                self.connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            return

        override = state.overrides.get((method, self.path)) or state.overrides.get(
            ("*", self.path)
        )
        if override is not None:
            body = override.get("body", b"")
            if isinstance(body, (dict, list)):
                raw = json.dumps(body).encode("utf-8")
                content_type = override.get("content_type", "application/json")
            elif isinstance(body, str):
                raw = body.encode("utf-8")
                content_type = override.get(
                    "content_type", "text/plain; charset=utf-8"
                )
            else:
                raw = bytes(body)
                content_type = override.get("content_type", "application/octet-stream")
            close_after = self.path in state.close_after_paths
            self._send(
                override.get("status", 200),
                raw,
                content_type,
                override.get("headers"),
            )
            if close_after:
                self.close_connection = True
            return

        close_after = self.path in state.close_after_paths
        status, body, content_type = self._route(method, self.path, parsed_body, state)
        if isinstance(body, (dict, list)):
            raw = json.dumps(body).encode("utf-8")
            content_type = content_type or "application/json"
        elif isinstance(body, str):
            raw = body.encode("utf-8")
        else:
            raw = bytes(body)
        self._send(status, raw, content_type or "application/json")
        if close_after:
            self.close_connection = True

    @staticmethod
    def _route(method, path, parsed_body, state):
        split = urllib.parse.urlsplit(path)
        route_path = split.path
        query = urllib.parse.parse_qs(split.query, keep_blank_values=True)
        if method == "GET":
            if route_path == "/v1/status":
                return 200, state.status_payload, "application/json"
            if route_path == "/v1/ui-tree":
                payload = dict(state.ui_tree_payload)
                window_values = query.get("window_package")
                if window_values:
                    payload["window_package"] = window_values[0]
                return 200, payload, "application/json"
            if route_path == "/v1/screenshot":
                return 200, JPEG_BYTES, "image/jpeg"
            if route_path == "/v1/apps":
                return 200, {"apps": state.apps}, "application/json"
            if route_path == "/v1/clipboard":
                return 200, {"text": state.clipboard}, "application/json"
        elif method == "POST":
            if route_path == "/v1/clipboard":
                if not isinstance(parsed_body, dict) or not isinstance(
                    parsed_body.get("text"), str
                ):
                    return (
                        400,
                        {"code": "INVALID_REQUEST", "error": "text (string) is required"},
                        "application/json",
                    )
                state.clipboard = parsed_body["text"]
                return 200, {"ok": True, "text": state.clipboard}, "application/json"
            if route_path in (
                "/v1/click",
                "/v1/type",
                "/v1/swipe",
                "/v1/key",
                "/v1/open-app",
                "/v1/media",
                "/v1/done",
            ):
                return (
                    200,
                    {"ok": True, "endpoint": route_path, "received": parsed_body},
                    "application/json",
                )
        return (
            404,
            {"code": "NOT_FOUND", "error": f"no mock route for {method} {path}"},
            "application/json",
        )


class MockPhoneServer(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, server_address, handler_class):
        super().__init__(server_address, handler_class)
        self.state = MockPhoneState()


class MockPhoneTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.httpd = MockPhoneServer(("127.0.0.1", 0), MockPhoneHandler)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(
            target=self.httpd.serve_forever,
            kwargs={"poll_interval": 0.02},
            daemon=True,
        )
        self.thread.start()
        self.state = self.httpd.state
        self.mcp = mod.PhoneMCPServer(port=self.port)

    def tearDown(self) -> None:
        self.mcp.close()
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=5)

    # ----- helpers -----

    def payload_of(self, result: dict):
        self.assertFalse(result.get("isError"), result)
        self.assertEqual(len(result["content"]), 1, result)
        block = result["content"][0]
        self.assertEqual(block["type"], "text")
        return json.loads(block["text"])

    def error_text(self, result: dict) -> str:
        self.assertTrue(result.get("isError"), result)
        self.assertEqual(len(result["content"]), 1, result)
        block = result["content"][0]
        self.assertEqual(block["type"], "text")
        return block["text"]

    def unused_port(self) -> int:
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            probe.bind(("127.0.0.1", 0))
            return probe.getsockname()[1]
        finally:
            probe.close()


class TestMcpProtocol(unittest.TestCase):
    def setUp(self) -> None:
        # No HTTP call is made in these tests; port 1 is never contacted.
        self.mcp = mod.PhoneMCPServer(port=1)

    def tearDown(self) -> None:
        self.mcp.close()

    def request(self, method: str, params=None, request_id=1):
        message = {"jsonrpc": "2.0", "id": request_id, "method": method}
        if params is not None:
            message["params"] = params
        return self.mcp.handle_message(message)

    def test_initialize_defaults_and_version_echo(self) -> None:
        response = self.request("initialize", {"protocolVersion": "2025-03-26"})
        self.assertEqual(response["jsonrpc"], "2.0")
        self.assertEqual(response["id"], 1)
        self.assertEqual(response["result"]["protocolVersion"], "2025-03-26")
        self.assertEqual(response["result"]["capabilities"], {"tools": {}})
        self.assertEqual(
            response["result"]["serverInfo"], {"name": "colab-phone", "version": "0.3.1"}
        )

        default_response = self.mcp.handle_message(
            {"jsonrpc": "2.0", "id": 2, "method": "initialize"}
        )
        self.assertEqual(default_response["result"]["protocolVersion"], "2024-11-05")

        empty_version = self.request("initialize", {"protocolVersion": ""}, request_id=3)
        self.assertEqual(empty_version["result"]["protocolVersion"], "2024-11-05")

    def test_notifications_get_no_response(self) -> None:
        self.assertIsNone(
            self.mcp.handle_message({"jsonrpc": "2.0", "method": "notifications/initialized"})
        )
        self.assertIsNone(
            self.mcp.handle_line(
                json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"})
            )
        )
        self.assertIsNone(self.mcp.handle_message({"jsonrpc": "2.0", "method": "unknown/notification"}))
        # A notification must not consume or alter the next request.
        ping = self.request("ping", request_id=9)
        self.assertEqual(ping, {"jsonrpc": "2.0", "id": 9, "result": {}})

    def test_empty_lines_are_ignored(self) -> None:
        self.assertIsNone(self.mcp.handle_line(""))
        self.assertIsNone(self.mcp.handle_line("   \t  "))
        self.assertIsNone(self.mcp.handle_line("\n"))

    def test_tools_list_names_and_schemas(self) -> None:
        response = self.request("tools/list")
        tools = response["result"]["tools"]
        self.assertEqual(len(tools), 12)
        self.assertEqual([tool["name"] for tool in tools], EXPECTED_TOOL_NAMES)

        by_name = {tool["name"]: tool for tool in tools}
        for tool in tools:
            self.assertEqual(set(tool.keys()), {"name", "description", "inputSchema"})
            self.assertIsInstance(tool["description"], str)
            self.assertTrue(tool["description"])
            schema = tool["inputSchema"]
            self.assertEqual(schema["type"], "object")
            self.assertIsInstance(schema["properties"], dict)
            self.assertIs(schema["additionalProperties"], False)

        for name in ("phone_status", "phone_screenshot"):
            self.assertEqual(by_name[name]["inputSchema"]["properties"], {})
        ui_tree_props = by_name["phone_ui_tree"]["inputSchema"]["properties"]
        self.assertEqual(set(ui_tree_props), {"window_package"})
        self.assertEqual(ui_tree_props["window_package"]["type"], "string")
        for name in EXPECTED_TOOL_NAMES:
            if name not in ("phone_type", "phone_key", "phone_media"):
                self.assertNotIn("required", by_name[name]["inputSchema"])

        click_props = by_name["phone_click"]["inputSchema"]["properties"]
        self.assertEqual(
            set(click_props), {"id", "x", "y", "long_click", "window_package"}
        )
        self.assertEqual(click_props["id"]["type"], "string")
        self.assertEqual(click_props["x"]["type"], "integer")
        self.assertEqual(click_props["y"]["type"], "integer")
        self.assertEqual(click_props["long_click"]["type"], "boolean")
        self.assertEqual(click_props["window_package"]["type"], "string")

        type_schema = by_name["phone_type"]["inputSchema"]
        self.assertEqual(type_schema["required"], ["text"])
        type_props = type_schema["properties"]
        self.assertEqual(
            set(type_props), {"text", "id", "clear_first", "submit", "window_package"}
        )
        self.assertEqual(type_props["text"]["type"], "string")
        self.assertEqual(type_props["id"]["type"], "string")
        self.assertEqual(type_props["clear_first"]["type"], "boolean")
        self.assertEqual(type_props["submit"]["type"], "boolean")
        self.assertEqual(type_props["window_package"]["type"], "string")

        swipe_props = by_name["phone_swipe"]["inputSchema"]["properties"]
        self.assertEqual(
            set(swipe_props),
            {"direction", "id", "x1", "y1", "x2", "y2", "duration_ms", "window_package"},
        )
        self.assertEqual(swipe_props["direction"]["enum"], ["up", "down", "left", "right"])
        for key in ("x1", "y1", "x2", "y2", "duration_ms"):
            self.assertEqual(swipe_props[key]["type"], "integer")
        self.assertEqual(swipe_props["id"]["type"], "string")
        self.assertEqual(swipe_props["window_package"]["type"], "string")

        key_schema = by_name["phone_key"]["inputSchema"]
        self.assertEqual(key_schema["required"], ["key"])
        self.assertEqual(set(key_schema["properties"]), {"key"})
        self.assertEqual(
            key_schema["properties"]["key"]["enum"],
            ["back", "home", "recents", "notifications", "quick_settings"],
        )
        self.assertEqual(key_schema["properties"]["key"]["type"], "string")

        open_props = by_name["phone_open_app"]["inputSchema"]["properties"]
        self.assertEqual(set(open_props), {"package", "query", "url", "mode"})
        for key in ("package", "query", "url"):
            self.assertEqual(open_props[key]["type"], "string")
        self.assertEqual(open_props["mode"]["type"], "string")
        self.assertEqual(open_props["mode"]["enum"], ["popup", "fullscreen"])

        apps_props = by_name["phone_list_apps"]["inputSchema"]["properties"]
        self.assertEqual(set(apps_props), {"query"})
        self.assertEqual(apps_props["query"]["type"], "string")

        media_schema = by_name["phone_media"]["inputSchema"]
        self.assertEqual(media_schema["required"], ["action"])
        media_props = media_schema["properties"]
        self.assertEqual(set(media_props), {"action", "level"})
        self.assertEqual(
            media_props["action"]["enum"],
            ["play_pause", "next", "prev", "volume_up", "volume_down", "volume_set"],
        )
        self.assertEqual(media_props["level"]["type"], "integer")
        self.assertEqual(media_props["level"]["minimum"], 0)
        self.assertEqual(media_props["level"]["maximum"], 100)

        clipboard_props = by_name["phone_clipboard"]["inputSchema"]["properties"]
        self.assertEqual(set(clipboard_props), {"action", "text"})
        self.assertEqual(clipboard_props["action"]["enum"], ["get", "set"])
        self.assertEqual(clipboard_props["action"]["type"], "string")
        self.assertEqual(clipboard_props["text"]["type"], "string")

        done_schema = by_name["phone_done"]["inputSchema"]
        self.assertNotIn("required", done_schema)
        done_props = done_schema["properties"]
        self.assertEqual(set(done_props), {"message", "return_to_package"})
        self.assertEqual(done_props["message"]["type"], "string")
        self.assertEqual(done_props["return_to_package"]["type"], "string")

    def test_unknown_method_returns_32601(self) -> None:
        response = self.request("does/not/exist", request_id=7)
        self.assertEqual(response["id"], 7)
        self.assertNotIn("result", response)
        self.assertEqual(response["error"]["code"], -32601)
        self.assertIn("Method not found", response["error"]["message"])

    def test_unknown_tool_returns_tool_error(self) -> None:
        response = self.request(
            "tools/call", {"name": "phone_nope", "arguments": {}}, request_id=8
        )
        self.assertEqual(response["id"], 8)
        self.assertNotIn("error", response)
        result = response["result"]
        self.assertTrue(result["isError"])
        self.assertEqual(len(result["content"]), 1)
        self.assertEqual(result["content"][0]["type"], "text")
        text = result["content"][0]["text"]
        self.assertIn("UNKNOWN_TOOL", text)
        self.assertIn("Unknown tool: phone_nope", text)
        self.assertIn("phone_status", text)

    def test_parse_errors_and_invalid_requests(self) -> None:
        parse_error = self.mcp.handle_line("{not valid json")
        self.assertEqual(parse_error["id"], None)
        self.assertEqual(parse_error["error"]["code"], -32700)

        batch_error = self.mcp.handle_message(
            [{"jsonrpc": "2.0", "id": 1, "method": "ping"}]
        )
        self.assertEqual(batch_error["id"], None)
        self.assertEqual(batch_error["error"]["code"], -32600)

        missing_method = self.mcp.handle_message({"jsonrpc": "2.0", "id": 4})
        self.assertEqual(missing_method["id"], 4)
        self.assertEqual(missing_method["error"]["code"], -32600)

        bad_params = self.mcp.handle_message(
            {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": "nope"}
        )
        self.assertEqual(bad_params["error"]["code"], -32602)

        bad_name = self.mcp.handle_message(
            {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": 123}}
        )
        self.assertEqual(bad_name["error"]["code"], -32602)

        bad_arguments = self.mcp.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {"name": "phone_status", "arguments": []},
            }
        )
        self.assertEqual(bad_arguments["error"]["code"], -32602)


class TestTools(MockPhoneTestCase):
    def test_phone_status(self) -> None:
        payload = self.payload_of(self.mcp.call_tool("phone_status", {}))
        self.assertEqual(payload, self.state.status_payload)
        self.assertEqual(self.state.requests[-1]["method"], "GET")
        self.assertEqual(self.state.requests[-1]["path"], "/v1/status")

    def test_phone_ui_tree(self) -> None:
        payload = self.payload_of(self.mcp.call_tool("phone_ui_tree", {}))
        self.assertEqual(payload, self.state.ui_tree_payload)
        self.assertEqual(self.state.requests[-1]["method"], "GET")
        self.assertEqual(self.state.requests[-1]["path"], "/v1/ui-tree")

    def test_phone_ui_tree_window_package(self) -> None:
        payload = self.payload_of(
            self.mcp.call_tool("phone_ui_tree", {"window_package": "com.example.app"})
        )
        self.assertEqual(payload["window_package"], "com.example.app")
        self.assertEqual(self.state.requests[-1]["method"], "GET")
        self.assertEqual(
            self.state.requests[-1]["path"],
            "/v1/ui-tree?window_package=com.example.app",
        )

        # Surrounding whitespace is stripped cleanly.
        payload = self.payload_of(
            self.mcp.call_tool(
                "phone_ui_tree", {"window_package": "  com.example.app  "}
            )
        )
        self.assertEqual(payload["window_package"], "com.example.app")
        self.assertEqual(
            self.state.requests[-1]["path"],
            "/v1/ui-tree?window_package=com.example.app",
        )

        # Special characters are URL-encoded in the query string.
        package = "com.example.my app&x=1/ä"
        payload = self.payload_of(
            self.mcp.call_tool("phone_ui_tree", {"window_package": package})
        )
        self.assertEqual(payload["window_package"], package)
        self.assertEqual(
            self.state.requests[-1]["path"],
            "/v1/ui-tree?window_package=com.example.my+app%26x%3D1%2F%C3%A4",
        )

        # Empty or whitespace-only window_package falls back to the plain route.
        for blank in ("", "   ", "\t\n"):
            with self.subTest(blank=blank):
                payload = self.payload_of(
                    self.mcp.call_tool("phone_ui_tree", {"window_package": blank})
                )
                self.assertNotIn("window_package", payload)
                self.assertEqual(self.state.requests[-1]["path"], "/v1/ui-tree")

        payload = self.payload_of(self.mcp.call_tool("phone_ui_tree", {}))
        self.assertNotIn("window_package", payload)
        self.assertEqual(self.state.requests[-1]["path"], "/v1/ui-tree")

    def test_phone_screenshot_returns_image_block(self) -> None:
        result = self.mcp.call_tool("phone_screenshot", {})
        self.assertFalse(result["isError"], result)
        self.assertEqual(len(result["content"]), 1)
        block = result["content"][0]
        self.assertEqual(set(block.keys()), {"type", "data", "mimeType"})
        self.assertEqual(block["type"], "image")
        self.assertEqual(block["mimeType"], "image/jpeg")
        decoded = base64.b64decode(block["data"], validate=True)
        self.assertEqual(decoded, JPEG_BYTES)
        self.assertTrue(decoded.startswith(b"\xff\xd8"))
        self.assertTrue(decoded.endswith(b"\xff\xd9"))
        self.assertEqual(self.state.requests[-1]["method"], "GET")
        self.assertEqual(self.state.requests[-1]["path"], "/v1/screenshot")

    def test_phone_click_by_id_and_coordinates(self) -> None:
        payload = self.payload_of(
            self.mcp.call_tool("phone_click", {"id": "node-7", "long_click": True})
        )
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["endpoint"], "/v1/click")
        self.assertEqual(payload["received"], {"id": "node-7", "long_click": True})
        record = self.state.requests[-1]
        self.assertEqual(record["method"], "POST")
        self.assertEqual(record["path"], "/v1/click")
        self.assertEqual(record["content_type"], "application/json")
        self.assertEqual(record["body"], {"id": "node-7", "long_click": True})

        payload = self.payload_of(self.mcp.call_tool("phone_click", {"x": 120, "y": 340}))
        self.assertEqual(payload["received"], {"x": 120, "y": 340})
        self.assertEqual(self.state.requests[-1]["body"], {"x": 120, "y": 340})

    def test_phone_type(self) -> None:
        args = {
            "text": "hello world",
            "id": "search-box",
            "clear_first": True,
            "submit": True,
        }
        payload = self.payload_of(self.mcp.call_tool("phone_type", args))
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["endpoint"], "/v1/type")
        self.assertEqual(payload["received"], args)
        record = self.state.requests[-1]
        self.assertEqual(record["method"], "POST")
        self.assertEqual(record["path"], "/v1/type")
        self.assertEqual(record["content_type"], "application/json")

        minimal = self.payload_of(self.mcp.call_tool("phone_type", {"text": "just text"}))
        self.assertEqual(minimal["received"], {"text": "just text"})

    def test_phone_swipe(self) -> None:
        args = {"direction": "up", "duration_ms": 300}
        payload = self.payload_of(self.mcp.call_tool("phone_swipe", args))
        self.assertEqual(payload["received"], args)
        self.assertEqual(self.state.requests[-1]["path"], "/v1/swipe")

        coord_args = {"x1": 10, "y1": 20, "x2": 30, "y2": 40, "duration_ms": 250}
        payload = self.payload_of(self.mcp.call_tool("phone_swipe", coord_args))
        self.assertEqual(payload["received"], coord_args)
        self.assertEqual(self.state.requests[-1]["method"], "POST")

    def test_phone_key(self) -> None:
        for key in ("back", "home", "recents", "notifications", "quick_settings"):
            with self.subTest(key=key):
                payload = self.payload_of(self.mcp.call_tool("phone_key", {"key": key}))
                self.assertEqual(payload["received"], {"key": key})
                record = self.state.requests[-1]
                self.assertEqual(record["method"], "POST")
                self.assertEqual(record["path"], "/v1/key")

    def test_phone_open_app(self) -> None:
        cases = [
            {"package": "com.android.chrome"},
            {"query": "colab tunnel"},
            {"url": "https://example.com/path"},
            {
                "package": "com.android.chrome",
                "url": "https://example.com",
            },
        ]
        for args in cases:
            with self.subTest(args=args):
                payload = self.payload_of(self.mcp.call_tool("phone_open_app", args))
                self.assertEqual(payload["received"], args)
                record = self.state.requests[-1]
                self.assertEqual(record["method"], "POST")
                self.assertEqual(record["path"], "/v1/open-app")

        payload = self.payload_of(self.mcp.call_tool("phone_open_app", {}))
        self.assertEqual(payload["received"], {})

    def test_phone_open_app_mode(self) -> None:
        for mode in ("popup", "fullscreen"):
            with self.subTest(mode=mode):
                args = {"package": "com.android.chrome", "mode": mode}
                payload = self.payload_of(self.mcp.call_tool("phone_open_app", args))
                self.assertEqual(payload["received"], args)
                self.assertEqual(payload["endpoint"], "/v1/open-app")
                record = self.state.requests[-1]
                self.assertEqual(record["method"], "POST")
                self.assertEqual(record["path"], "/v1/open-app")
                self.assertEqual(record["body"], args)

        before = len(self.state.requests)
        text = self.error_text(
            self.mcp.call_tool(
                "phone_open_app", {"package": "com.android.chrome", "mode": "split"}
            )
        )
        self.assertIn("INVALID_ARGUMENTS", text)
        self.assertIn("must be one of: popup, fullscreen", text)
        self.assertEqual(len(self.state.requests), before)

    def test_phone_actions_forward_window_package(self) -> None:
        cases = [
            (
                "phone_click",
                {"x": 10, "y": 20, "window_package": "com.example.app"},
                "/v1/click",
            ),
            (
                "phone_click",
                {"id": "node-1", "window_package": "com.example.app"},
                "/v1/click",
            ),
            (
                "phone_type",
                {"text": "hello", "window_package": "com.example.app"},
                "/v1/type",
            ),
            (
                "phone_swipe",
                {"direction": "up", "window_package": "com.example.app"},
                "/v1/swipe",
            ),
        ]
        for tool_name, args, endpoint in cases:
            with self.subTest(tool=tool_name, args=args):
                payload = self.payload_of(self.mcp.call_tool(tool_name, args))
                self.assertTrue(payload["ok"])
                self.assertEqual(payload["endpoint"], endpoint)
                self.assertEqual(payload["received"], args)
                record = self.state.requests[-1]
                self.assertEqual(record["method"], "POST")
                self.assertEqual(record["path"], endpoint)
                self.assertEqual(record["content_type"], "application/json")
                self.assertEqual(record["body"], args)

    def test_phone_done(self) -> None:
        cases = [
            {},
            {"message": "All done"},
            {"return_to_package": "com.android.launcher3"},
            {
                "message": "Finished settings",
                "return_to_package": "com.android.launcher3",
            },
        ]
        for args in cases:
            with self.subTest(args=args):
                payload = self.payload_of(self.mcp.call_tool("phone_done", args))
                self.assertTrue(payload["ok"])
                self.assertEqual(payload["endpoint"], "/v1/done")
                self.assertEqual(payload["received"], args)
                record = self.state.requests[-1]
                self.assertEqual(record["method"], "POST")
                self.assertEqual(record["path"], "/v1/done")
                self.assertEqual(record["content_type"], "application/json")
                self.assertEqual(record["body"], args)

    def test_window_not_found_error_mapping(self) -> None:
        self.state.overrides[("GET", "/v1/ui-tree")] = {
            "status": 404,
            "body": {
                "code": "WINDOW_NOT_FOUND",
                "error": "no window for package com.missing.app",
            },
        }
        result = self.mcp.call_tool("phone_ui_tree", {})
        text = self.error_text(result)
        self.assertIn("WINDOW_NOT_FOUND", text)
        self.assertIn("HTTP 404", text)
        self.assertIn("No accessibility window matched", text)
        self.assertIn("window_package", text)
        self.assertIn("phone_ui_tree", text)
        self.assertIn("no window for package com.missing.app", text)
        del self.state.overrides[("GET", "/v1/ui-tree")]

        query_path = "/v1/ui-tree?window_package=com.missing.app"
        self.state.overrides[("GET", query_path)] = {
            "status": 404,
            "body": {"code": "WINDOW_NOT_FOUND", "error": "window not found"},
        }
        result = self.mcp.call_tool(
            "phone_ui_tree", {"window_package": "com.missing.app"}
        )
        text = self.error_text(result)
        self.assertIn("WINDOW_NOT_FOUND", text)
        self.assertIn("HTTP 404", text)
        self.assertEqual(self.state.requests[-1]["path"], query_path)
        del self.state.overrides[("GET", query_path)]

    def test_phone_list_apps_filtering(self) -> None:
        payload = self.payload_of(self.mcp.call_tool("phone_list_apps", {}))
        self.assertEqual(payload["count"], 4)
        self.assertEqual(payload["total"], 4)
        self.assertEqual(
            [app["package"] for app in payload["apps"]],
            [app["package"] for app in self.state.apps],
        )
        self.assertNotIn("query", payload)

        payload = self.payload_of(self.mcp.call_tool("phone_list_apps", {"query": "CHROME"}))
        self.assertEqual([app["name"] for app in payload["apps"]], ["Chrome"])
        self.assertEqual(payload["query"], "CHROME")
        self.assertEqual(payload["count"], 1)
        self.assertEqual(payload["total"], 4)

        payload = self.payload_of(self.mcp.call_tool("phone_list_apps", {"query": "bank"}))
        self.assertEqual([app["name"] for app in payload["apps"]], ["MyBank"])
        self.assertTrue(payload["apps"][0]["blocked"])

        payload = self.payload_of(self.mcp.call_tool("phone_list_apps", {"query": "android"}))
        self.assertEqual(
            sorted(app["name"] for app in payload["apps"]),
            ["Chrome", "Settings", "YouTube"],
        )

        payload = self.payload_of(
            self.mcp.call_tool("phone_list_apps", {"query": "example.finance"})
        )
        self.assertEqual([app["name"] for app in payload["apps"]], ["MyBank"])

        payload = self.payload_of(
            self.mcp.call_tool("phone_list_apps", {"query": "zzz-no-match"})
        )
        self.assertEqual(payload["apps"], [])
        self.assertEqual(payload["count"], 0)
        self.assertEqual(payload["total"], 4)

        self.assertEqual(len(self.state.requests), 6)
        self.assertTrue(
            all(
                record["method"] == "GET" and record["path"] == "/v1/apps"
                for record in self.state.requests
            )
        )

    def test_phone_media(self) -> None:
        payload = self.payload_of(
            self.mcp.call_tool("phone_media", {"action": "play_pause"})
        )
        self.assertEqual(payload["received"], {"action": "play_pause"})
        self.assertEqual(self.state.requests[-1]["path"], "/v1/media")

        payload = self.payload_of(
            self.mcp.call_tool("phone_media", {"action": "volume_set", "level": 42})
        )
        self.assertEqual(payload["received"], {"action": "volume_set", "level": 42})
        self.assertEqual(self.state.requests[-1]["method"], "POST")

        payload = self.payload_of(self.mcp.call_tool("phone_media", {"action": "next"}))
        self.assertEqual(payload["received"], {"action": "next"})

    def test_phone_clipboard_get_and_set(self) -> None:
        payload = self.payload_of(self.mcp.call_tool("phone_clipboard", {}))
        self.assertEqual(payload, {"text": "initial clipboard"})
        self.assertEqual(self.state.requests[-1]["method"], "GET")
        self.assertEqual(self.state.requests[-1]["path"], "/v1/clipboard")

        payload = self.payload_of(
            self.mcp.call_tool("phone_clipboard", {"action": "set", "text": "copied value"})
        )
        self.assertEqual(payload["text"], "copied value")
        self.assertEqual(self.state.clipboard, "copied value")
        self.assertEqual(self.state.requests[-1]["method"], "POST")
        self.assertEqual(self.state.requests[-1]["body"], {"text": "copied value"})

        payload = self.payload_of(
            self.mcp.call_tool("phone_clipboard", {"action": "get"})
        )
        self.assertEqual(payload, {"text": "copied value"})
        self.assertEqual(self.state.requests[-1]["method"], "GET")

        # Text provided without action implies set.
        payload = self.payload_of(
            self.mcp.call_tool("phone_clipboard", {"text": "implicit set"})
        )
        self.assertEqual(payload["text"], "implicit set")
        self.assertEqual(self.state.clipboard, "implicit set")
        self.assertEqual(self.state.requests[-1]["method"], "POST")

        # Explicit get ignores text and performs a GET.
        payload = self.payload_of(
            self.mcp.call_tool("phone_clipboard", {"action": "get", "text": "ignored"})
        )
        self.assertEqual(payload, {"text": "implicit set"})
        self.assertEqual(self.state.requests[-1]["method"], "GET")

        # Empty text without action still counts as provided -> set.
        payload = self.payload_of(self.mcp.call_tool("phone_clipboard", {"text": ""}))
        self.assertEqual(payload["text"], "")
        self.assertEqual(self.state.clipboard, "")
        self.assertEqual(self.state.requests[-1]["method"], "POST")
        self.assertEqual(self.state.requests[-1]["body"], {"text": ""})

    def test_keepalive_reuses_single_connection(self) -> None:
        for _ in range(3):
            self.assertFalse(self.mcp.call_tool("phone_status", {})["isError"])
        self.assertFalse(self.mcp.call_tool("phone_ui_tree", {})["isError"])
        self.assertFalse(self.mcp.call_tool("phone_click", {"x": 10, "y": 20})["isError"])
        self.assertEqual(self.state.connection_count, 1)
        self.assertEqual(
            [record["connection_id"] for record in self.state.requests], [1, 1, 1, 1, 1]
        )

    def test_reconnect_after_server_sends_connection_close(self) -> None:
        self.state.overrides[("GET", "/v1/status")] = {
            "status": 200,
            "body": self.state.status_payload,
            "headers": {"Connection": "close"},
        }
        first = self.mcp.call_tool("phone_status", {})
        self.assertEqual(self.payload_of(first), self.state.status_payload)
        self.assertEqual(self.state.connection_count, 1)

        del self.state.overrides[("GET", "/v1/status")]
        second = self.mcp.call_tool("phone_status", {})
        self.assertEqual(self.payload_of(second), self.state.status_payload)
        self.assertEqual(self.state.connection_count, 2)
        self.assertEqual(
            [record["connection_id"] for record in self.state.requests], [1, 2]
        )

    def test_retry_once_after_stale_keepalive_socket(self) -> None:
        warmup = self.mcp.call_tool("phone_status", {})
        self.assertEqual(self.payload_of(warmup), self.state.status_payload)
        self.assertEqual(self.state.connection_count, 1)

        self.state.closed_event.clear()
        self.state.close_after_paths.add("/v1/status")
        closing = self.mcp.call_tool("phone_status", {})
        self.assertEqual(self.payload_of(closing), self.state.status_payload)
        self.assertTrue(
            self.state.closed_event.wait(timeout=2.0),
            "mock server did not close the keep-alive socket",
        )
        time.sleep(0.05)
        self.state.close_after_paths.discard("/v1/status")
        self.assertEqual(self.state.connection_count, 1)

        recovered = self.mcp.call_tool("phone_status", {})
        self.assertEqual(self.payload_of(recovered), self.state.status_payload)
        self.assertEqual(self.state.connection_count, 2)
        self.assertEqual(
            [record["connection_id"] for record in self.state.requests], [1, 1, 2]
        )
        self.assertEqual(len(self.state.requests), 3)

    def test_retry_exhaustion_returns_structured_error(self) -> None:
        self.state.abort_paths.add(("GET", "/v1/status"))
        result = self.mcp.call_tool("phone_status", {})
        text = self.error_text(result)
        self.assertIn("TUNNEL_UNREACHABLE", text)
        self.assertIn("disconnected or in standby", text)
        self.assertIn(f"127.0.0.1:{self.port}", text)
        self.assertEqual(self.state.connection_count, 2)
        self.assertEqual(len(self.state.requests), 2)

        # The MCP server stays alive after the failure.
        ping = self.mcp.handle_message({"jsonrpc": "2.0", "id": 77, "method": "ping"})
        self.assertEqual(ping["result"], {})

    def test_connection_refused_returns_structured_error(self) -> None:
        unused_port = self.unused_port()
        mcp = mod.PhoneMCPServer(port=unused_port)
        try:
            result = mcp.call_tool("phone_status", {})
        finally:
            mcp.close()
        text = self.error_text(result)
        self.assertIn("TUNNEL_UNREACHABLE", text)
        self.assertIn("disconnected or in standby", text)
        self.assertIn(f"127.0.0.1:{unused_port}", text)
        self.assertIn("connection refused", text.lower())

        # The shared server is unaffected by another client's connection failure.
        ping = self.mcp.handle_message({"jsonrpc": "2.0", "id": 78, "method": "ping"})
        self.assertEqual(ping["result"], {})
        self.assertEqual(self.mcp.call_tool("phone_status", {})["isError"], False)

    def test_phone_security_error_mappings(self) -> None:
        cases = [
            (
                403,
                "DISARMED",
                "Remote-control session is not armed",
                ["DISARMED", "HTTP 403", "disarmed", "Quick Settings Tile"],
            ),
            (
                403,
                "BLOCKED_SENSITIVE_APP",
                "sensitive screen: com.example.bank",
                [
                    "BLOCKED_SENSITIVE_APP",
                    "HTTP 403",
                    "Tier 3 Zero-Trust policy",
                    "sensitive app",
                    "com.example.bank",
                ],
            ),
            (
                403,
                "USER_DENIED",
                "user pressed deny",
                ["USER_DENIED", "HTTP 403", "user denied", "Tier 2"],
            ),
            (
                408,
                "APPROVAL_TIMEOUT",
                "prompt expired",
                ["APPROVAL_TIMEOUT", "HTTP 408", "timed out (30s)", "Tier 2"],
            ),
            (
                413,
                "BODY_TOO_LARGE",
                "payload too large",
                ["BODY_TOO_LARGE", "HTTP 413", "payload exceeded", "size limit"],
            ),
            (
                503,
                "ACCESSIBILITY_UNAVAILABLE",
                "accessibility service disabled",
                [
                    "ACCESSIBILITY_UNAVAILABLE",
                    "HTTP 503",
                    "Accessibility Service is not enabled",
                ],
            ),
        ]
        for status, code, server_error, tokens in cases:
            with self.subTest(code=code):
                self.state.overrides[("GET", "/v1/status")] = {
                    "status": status,
                    "body": {"code": code, "error": server_error},
                }
                result = self.mcp.call_tool("phone_status", {})
                text = self.error_text(result)
                for token in tokens:
                    self.assertIn(token, text)
                del self.state.overrides[("GET", "/v1/status")]

    def test_security_errors_on_post_and_screenshot(self) -> None:
        self.state.overrides[("POST", "/v1/click")] = {
            "status": 403,
            "body": {"code": "USER_DENIED", "error": "denied by user"},
        }
        text = self.error_text(self.mcp.call_tool("phone_click", {"x": 1, "y": 2}))
        self.assertIn("USER_DENIED", text)
        self.assertIn("HTTP 403", text)
        self.assertIn("Tier 2 confirmation prompt", text)
        del self.state.overrides[("POST", "/v1/click")]

        self.state.overrides[("GET", "/v1/screenshot")] = {
            "status": 403,
            "body": {"code": "DISARMED", "error": "not armed"},
        }
        result = self.mcp.call_tool("phone_screenshot", {})
        text = self.error_text(result)
        self.assertIn("DISARMED", text)
        self.assertIn("HTTP 403", text)
        del self.state.overrides[("GET", "/v1/screenshot")]

        self.state.overrides[("GET", "/v1/screenshot")] = {
            "status": 503,
            "body": {"code": "ACCESSIBILITY_UNAVAILABLE", "error": "a11y off"},
        }
        result = self.mcp.call_tool("phone_screenshot", {})
        text = self.error_text(result)
        self.assertIn("ACCESSIBILITY_UNAVAILABLE", text)
        self.assertIn("HTTP 503", text)
        self.assertNotIn("content", [block.get("type") for block in result["content"]])

    def test_generic_http_errors_and_invalid_json(self) -> None:
        self.state.overrides[("GET", "/v1/status")] = {
            "status": 500,
            "body": "boom: internal failure",
        }
        text = self.error_text(self.mcp.call_tool("phone_status", {}))
        self.assertIn("HTTP_ERROR", text)
        self.assertIn("HTTP 500", text)
        self.assertIn("boom: internal failure", text)

        self.state.overrides[("GET", "/v1/status")] = {
            "status": 400,
            "body": {"code": "INVALID_REQUEST", "error": "missing required field 'x'"},
        }
        text = self.error_text(self.mcp.call_tool("phone_status", {}))
        self.assertIn("INVALID_REQUEST", text)
        self.assertIn("HTTP 400", text)
        self.assertIn("missing required field 'x'", text)

        self.state.overrides[("GET", "/v1/status")] = {
            "status": 200,
            "body": "<html>gateway page</html>",
            "content_type": "text/html",
        }
        text = self.error_text(self.mcp.call_tool("phone_status", {}))
        self.assertIn("INVALID_RESPONSE", text)
        self.assertIn("invalid JSON", text)
        self.assertIn("<html>gateway page</html>", text)

        self.state.overrides[("GET", "/v1/apps")] = {
            "status": 200,
            "body": {"unexpected": True},
        }
        result = self.mcp.call_tool("phone_list_apps", {})
        text = self.error_text(result)
        self.assertIn("INVALID_RESPONSE", text)
        self.assertIn("/v1/apps", text)

    def test_argument_validation(self) -> None:
        cases = [
            ("phone_type", {}, "Missing required argument"),
            ("phone_type", {"text": 123}, "must be a string"),
            ("phone_key", {"key": "power"}, "must be one of"),
            ("phone_key", {}, "Missing required argument"),
            ("phone_media", {"action": "play_pause", "level": 101}, "must be <= 100"),
            ("phone_media", {"action": "play_pause", "level": -1}, "must be >= 0"),
            ("phone_media", {"action": "play_pause", "level": "high"}, "must be an integer"),
            ("phone_media", {"action": "rewind"}, "must be one of"),
            ("phone_swipe", {"direction": "diagonal"}, "must be one of"),
            ("phone_click", {"x": "10", "y": 20}, "must be an integer"),
            ("phone_click", {"x": True, "y": 20}, "must be an integer"),
            ("phone_click", {"bogus": 1}, "Unknown argument"),
            ("phone_clipboard", {"action": "set"}, "text"),
            ("phone_clipboard", {"action": "copy"}, "must be one of"),
            ("phone_status", {"unexpected": True}, "Unknown argument"),
            ("phone_open_app", {"package": 42}, "must be a string"),
            ("phone_open_app", {"mode": "split"}, "must be one of"),
            ("phone_open_app", {"mode": 1}, "must be a string"),
            ("phone_ui_tree", {"window_package": 42}, "must be a string"),
            ("phone_click", {"window_package": 42}, "must be a string"),
            ("phone_type", {"text": "x", "window_package": False}, "must be a string"),
            ("phone_swipe", {"window_package": []}, "must be a string"),
            ("phone_done", {"message": 42}, "must be a string"),
            ("phone_done", {"return_to_package": 42}, "must be a string"),
            ("phone_done", {"bogus": True}, "Unknown argument"),
            ("phone_list_apps", {"query": 42}, "must be a string"),
        ]
        for tool_name, args, expected in cases:
            with self.subTest(tool=tool_name, args=args):
                result = self.mcp.call_tool(tool_name, args)
                text = self.error_text(result)
                self.assertIn("INVALID_ARGUMENTS", text)
                self.assertIn(expected, text)
        self.assertEqual(self.state.requests, [])

    def test_unknown_tool_via_call_tool(self) -> None:
        text = self.error_text(self.mcp.call_tool("phone_nope", {}))
        self.assertIn("UNKNOWN_TOOL", text)
        self.assertIn("Unknown tool: phone_nope", text)
        self.assertEqual(self.state.requests, [])

    def test_integral_float_coordinates_are_normalized(self) -> None:
        payload = self.payload_of(
            self.mcp.call_tool("phone_click", {"x": 10.0, "y": 20.0})
        )
        self.assertEqual(payload["received"], {"x": 10, "y": 20})
        record = self.state.requests[-1]
        self.assertEqual(record["body"], {"x": 10, "y": 20})
        self.assertNotIn(".0", record["raw_body"].decode("utf-8"))


class TestCli(MockPhoneTestCase):
    def invoke_cli(
        self, *args: str, extra_env: dict[str, str] | None = None
    ) -> subprocess.CompletedProcess:
        env = os.environ.copy()
        env.pop("COLAB_PHONE_PORT", None)
        if extra_env:
            env.update(extra_env)
        return subprocess.run(
            [sys.executable, str(SCRIPT), *args],
            capture_output=True,
            text=True,
            timeout=20,
            env=env,
        )

    def test_cli_status_success(self) -> None:
        proc = self.invoke_cli("--port", str(self.port), "--cli", "phone_status")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        result = json.loads(proc.stdout)
        self.assertFalse(result["isError"])
        payload = json.loads(result["content"][0]["text"])
        self.assertEqual(payload, self.state.status_payload)

    def test_cli_with_json_args_and_post(self) -> None:
        proc = self.invoke_cli(
            "--port", str(self.port), "--cli", "phone_list_apps", '{"query": "bank"}'
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        result = json.loads(proc.stdout)
        self.assertFalse(result["isError"])
        payload = json.loads(result["content"][0]["text"])
        self.assertEqual([app["name"] for app in payload["apps"]], ["MyBank"])

        proc = self.invoke_cli(
            "--port", str(self.port), "--cli", "phone_key", '{"key": "home"}'
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertFalse(json.loads(proc.stdout)["isError"])
        self.assertEqual(self.state.requests[-1]["path"], "/v1/key")
        self.assertEqual(self.state.requests[-1]["body"], {"key": "home"})

    def test_cli_env_port_and_cli_port_precedence(self) -> None:
        proc = self.invoke_cli(
            "--cli", "phone_status", extra_env={"COLAB_PHONE_PORT": str(self.port)}
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        result = json.loads(proc.stdout)
        self.assertFalse(result["isError"])

        # --port overrides COLAB_PHONE_PORT (even if the env value is invalid).
        proc = self.invoke_cli(
            "--port",
            str(self.port),
            "--cli",
            "phone_status",
            extra_env={"COLAB_PHONE_PORT": "not-a-port"},
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertFalse(json.loads(proc.stdout)["isError"])

    def test_cli_error_exit_codes(self) -> None:
        self.state.overrides[("GET", "/v1/status")] = {
            "status": 403,
            "body": {"code": "DISARMED", "error": "not armed"},
        }
        proc = self.invoke_cli("--port", str(self.port), "--cli", "phone_status")
        self.assertEqual(proc.returncode, 1)
        result = json.loads(proc.stdout)
        self.assertTrue(result["isError"])
        text = result["content"][0]["text"]
        self.assertIn("DISARMED", text)
        self.assertIn("HTTP 403", text)

        proc = self.invoke_cli("--port", str(self.port), "--cli", "phone_nope")
        self.assertEqual(proc.returncode, 1)
        result = json.loads(proc.stdout)
        self.assertTrue(result["isError"])
        self.assertIn("Unknown tool", result["content"][0]["text"])

    def test_cli_connection_refused_exit_code(self) -> None:
        unused_port = self.unused_port()
        proc = self.invoke_cli("--port", str(unused_port), "--cli", "phone_status")
        self.assertEqual(proc.returncode, 1)
        result = json.loads(proc.stdout)
        self.assertTrue(result["isError"])
        text = result["content"][0]["text"]
        self.assertIn("TUNNEL_UNREACHABLE", text)
        self.assertIn(f"127.0.0.1:{unused_port}", text)

    def test_cli_argument_errors_exit_2(self) -> None:
        proc = self.invoke_cli("--port", str(self.port), "--cli", "phone_status", "{bad")
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(proc.stdout, "")
        self.assertIn("invalid JSON", proc.stderr)

        proc = self.invoke_cli("--port", str(self.port), "--cli", "phone_status", "[1, 2]")
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(proc.stdout, "")
        self.assertIn("must be a JSON object", proc.stderr)

        proc = self.invoke_cli(
            "--port", str(self.port), "--cli", "phone_status", "{}", "extra"
        )
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(proc.stdout, "")
        self.assertIn("--cli", proc.stderr)

    def test_cli_invalid_port_env_exit_2(self) -> None:
        proc = self.invoke_cli(
            "--cli", "phone_status", extra_env={"COLAB_PHONE_PORT": "not-a-port"}
        )
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(proc.stdout, "")
        self.assertIn("Invalid port", proc.stderr)

        proc = self.invoke_cli(
            "--cli", "phone_status", extra_env={"COLAB_PHONE_PORT": "70000"}
        )
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(proc.stdout, "")
        self.assertIn("Invalid port", proc.stderr)


class TestPortResolution(unittest.TestCase):
    def test_default_port_and_env_override(self) -> None:
        self.assertEqual(mod.DEFAULT_PORT, 49380)
        self.assertEqual(mod.PORT_ENV_VAR, "COLAB_PHONE_PORT")
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(mod.resolve_port(), 49380)
        with mock.patch.dict(os.environ, {"COLAB_PHONE_PORT": "50001"}):
            self.assertEqual(mod.resolve_port(), 50001)
            self.assertEqual(mod.resolve_port(51234), 51234)
        with self.assertRaises(ValueError):
            mod.resolve_port(0)
        with self.assertRaises(ValueError):
            mod.resolve_port(65536)
        with mock.patch.dict(os.environ, {"COLAB_PHONE_PORT": "abc"}):
            with self.assertRaises(ValueError):
                mod.resolve_port()


class TestStdioFraming(MockPhoneTestCase):
    def run_stdio_session(self, lines: list[str]) -> tuple[int, str, str]:
        env = os.environ.copy()
        env.pop("COLAB_PHONE_PORT", None)
        proc = subprocess.Popen(
            [sys.executable, str(SCRIPT), "--port", str(self.port)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
        )
        try:
            stdout, stderr = proc.communicate(
                input="\n".join(lines) + "\n", timeout=25
            )
        except subprocess.TimeoutExpired:
            proc.kill()
            stdout, stderr = proc.communicate()
            self.fail(f"MCP server timed out. stdout={stdout!r} stderr={stderr!r}")
        return proc.returncode, stdout, stderr

    @staticmethod
    def parse_responses(stdout: str) -> list[dict]:
        lines = [line for line in stdout.splitlines() if line.strip()]
        responses = []
        for line in lines:
            try:
                parsed = json.loads(line)
            except json.JSONDecodeError as exc:
                raise AssertionError(f"Non-JSON line on stdout: {line!r} ({exc})") from exc
            if not isinstance(parsed, dict):
                raise AssertionError(f"Stdout JSON line is not an object: {parsed!r}")
            responses.append(parsed)
        return responses

    def test_full_stdio_session(self) -> None:
        lines = [
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-03-26",
                        "capabilities": {},
                        "clientInfo": {"name": "unittest", "version": "1.0"},
                    },
                }
            ),
            json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            "",
            "   ",
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping"}),
            json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}),
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {"name": "phone_status", "arguments": {}},
                }
            ),
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": {"name": "phone_screenshot"},
                }
            ),
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 6,
                    "method": "tools/call",
                    "params": {"name": "phone_key", "arguments": {"key": "home"}},
                }
            ),
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 7,
                    "method": "tools/call",
                    "params": {"name": "phone_does_not_exist", "arguments": {}},
                }
            ),
            json.dumps({"jsonrpc": "2.0", "id": 8, "method": "bogus/method"}),
            "{not valid json",
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 9,
                    "method": "tools/call",
                    "params": {"name": "phone_list_apps", "arguments": {"query": "bank"}},
                }
            ),
        ]
        returncode, stdout, stderr = self.run_stdio_session(lines)
        self.assertEqual(returncode, 0, stderr)
        responses = self.parse_responses(stdout)
        self.assertEqual(len(responses), 10, stdout)
        for response in responses:
            self.assertEqual(response["jsonrpc"], "2.0")

        ids = [response["id"] for response in responses]
        self.assertEqual(ids, [1, 2, 3, 4, 5, 6, 7, 8, None, 9])
        by_id = {response["id"]: response for response in responses if response["id"] is not None}

        init = by_id[1]["result"]
        self.assertEqual(init["protocolVersion"], "2025-03-26")
        self.assertEqual(init["capabilities"], {"tools": {}})
        self.assertEqual(init["serverInfo"], {"name": "colab-phone", "version": "0.3.1"})

        self.assertEqual(by_id[2]["result"], {})

        tools = by_id[3]["result"]["tools"]
        self.assertEqual([tool["name"] for tool in tools], EXPECTED_TOOL_NAMES)
        for tool in tools:
            self.assertEqual(tool["inputSchema"]["type"], "object")

        status_result = by_id[4]["result"]
        self.assertFalse(status_result["isError"])
        self.assertEqual(
            json.loads(status_result["content"][0]["text"]), self.state.status_payload
        )

        screenshot_result = by_id[5]["result"]
        self.assertFalse(screenshot_result["isError"])
        image_block = screenshot_result["content"][0]
        self.assertEqual(image_block["type"], "image")
        self.assertEqual(image_block["mimeType"], "image/jpeg")
        self.assertEqual(base64.b64decode(image_block["data"], validate=True), JPEG_BYTES)

        key_result = by_id[6]["result"]
        self.assertFalse(key_result["isError"])
        self.assertEqual(self.state.requests[-2]["path"], "/v1/key")
        self.assertEqual(self.state.requests[-2]["body"], {"key": "home"})

        unknown_tool = by_id[7]["result"]
        self.assertTrue(unknown_tool["isError"])
        self.assertIn("Unknown tool: phone_does_not_exist", unknown_tool["content"][0]["text"])

        self.assertEqual(by_id[8]["error"]["code"], -32601)

        parse_error = [response for response in responses if response["id"] is None]
        self.assertEqual(len(parse_error), 1)
        self.assertEqual(parse_error[0]["error"]["code"], -32700)

        apps_result = by_id[9]["result"]
        self.assertFalse(apps_result["isError"])
        apps_payload = json.loads(apps_result["content"][0]["text"])
        self.assertEqual([app["name"] for app in apps_payload["apps"]], ["MyBank"])
        self.assertEqual(apps_payload["query"], "bank")

    def test_default_protocol_version_over_stdio(self) -> None:
        lines = [json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize"})]
        returncode, stdout, stderr = self.run_stdio_session(lines)
        self.assertEqual(returncode, 0, stderr)
        responses = self.parse_responses(stdout)
        self.assertEqual(len(responses), 1)
        self.assertEqual(responses[0]["result"]["protocolVersion"], "2024-11-05")

    def test_protocol_errors_over_stdio_do_not_crash_server(self) -> None:
        lines = [
            json.dumps(
                {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": 123}}
            ),
            json.dumps(
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": "nope"}
            ),
            json.dumps([{"jsonrpc": "2.0", "id": 3, "method": "ping"}]),
            json.dumps({"jsonrpc": "2.0", "id": 4}),
            json.dumps({"jsonrpc": "2.0", "id": 5, "method": "ping"}),
        ]
        returncode, stdout, stderr = self.run_stdio_session(lines)
        self.assertEqual(returncode, 0, stderr)
        responses = self.parse_responses(stdout)
        self.assertEqual(len(responses), 5, stdout)
        ids = [response["id"] for response in responses]
        self.assertEqual(ids, [1, 2, None, 4, 5])
        self.assertEqual(responses[0]["error"]["code"], -32602)
        self.assertEqual(responses[1]["error"]["code"], -32602)
        self.assertEqual(responses[2]["error"]["code"], -32600)
        self.assertEqual(responses[3]["error"]["code"], -32600)
        self.assertEqual(responses[4]["result"], {})


if __name__ == "__main__":
    unittest.main()
