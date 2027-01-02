#!/usr/bin/env python3
"""Unit tests for colab_phone_mcp.py against a local mock phone HTTP server."""

from __future__ import annotations

import base64
import contextlib
import gzip
import http.client
import http.server
import io
import json
import os
import socket
import socketserver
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
    "phone_run",
]


def make_realistic_ui_tree(node_count: int = 80) -> dict:
    package = "com.example.store"
    class_names = [
        "android.widget.TextView",
        "android.widget.Button",
        "android.widget.ImageView",
        "android.widget.EditText",
        "android.view.ViewGroup",
        "android.view.View",
        "androidx.appcompat.widget.AppCompatTextView",
        "androidx.appcompat.widget.AppCompatButton",
        "androidx.recyclerview.widget.RecyclerView",
        "android.widget.FrameLayout",
    ]
    labels = [
        "Search products",
        "Add to cart",
        "Orders",
        "Account",
        "Continue",
        "Price",
        "Free shipping",
        "Checkout",
        "Filters",
        "Sort",
    ]
    view_ids = [
        "search_bar",
        "add_to_cart",
        "orders_button",
        "account_tab",
        "continue_button",
        "price_label",
        "shipping_badge",
        "checkout_button",
        "filter_button",
        "sort_button",
    ]
    nodes = []
    for index in range(node_count):
        row, col = divmod(index, 4)
        left = col * 270
        top = row * 120
        nodes.append(
            {
                "id": f"#{index + 1}",
                "text": labels[index % len(labels)] if index % 5 == 0 else "",
                "content_desc": f"Action {index}" if index % 6 == 0 else "",
                "view_id": (
                    f"{package}:id/{view_ids[index % len(view_ids)]}_{index % 10}"
                    if index % 3 != 2
                    else ""
                ),
                "class_name": class_names[index % len(class_names)],
                "bounds": [left, top, left + 260, top + 110],
                "clickable": index % 3 == 0,
                "editable": index % 11 == 0,
                "scrollable": index % 13 == 0,
                "checked": index % 17 == 0,
                "focused": index % 19 == 0,
            }
        )
    return {
        "package": package,
        "window_title": "Storefront",
        "node_count": node_count,
        "truncated": False,
        "windows": [
            {
                "package": package,
                "bounds": [0, 0, 1080, 2400],
                "focused": True,
                "active": True,
            },
            {
                "package": "com.android.systemui",
                "bounds": [0, 0, 1080, 96],
                "focused": False,
                "active": False,
            },
            {
                "package": "com.t3tools.t3code",
                "bounds": [0, 1000, 1080, 2400],
                "focused": False,
                "active": True,
            },
        ],
        "nodes": nodes,
    }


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
    disable_nagle_algorithm = True

    def log_message(self, format, *args):  # noqa: A002 - stdlib signature
        pass

    def setup(self) -> None:
        super().setup()
        state = self.server.state
        self._state = state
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
            getattr(self, "_state", self.server.state).closed_event.set()

    def do_GET(self) -> None:
        self._handle("GET")

    def do_POST(self) -> None:
        self._handle("POST")

    def _send(self, status, body, content_type, extra_headers=None) -> None:
        try:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            for key, value in (extra_headers or {}).items():
                self.send_header(key, value)
            self.end_headers()
            if body:
                self.wfile.write(body)
            self.wfile.flush()
        except OSError:
            # Client may have timed out and closed the socket before we replied.
            self.close_connection = True

    def _handle(self, method: str) -> None:
        state = getattr(self, "_state", self.server.state)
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
            "headers": {key.lower(): value for key, value in self.headers.items()},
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
            delay = override.get("delay")
            if isinstance(delay, (int, float)) and delay > 0:
                time.sleep(delay)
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
            extra_headers = dict(override.get("headers") or {})
            if override.get("gzip"):
                raw = gzip.compress(raw)
                if not any(
                    key.lower() == "content-encoding" for key in extra_headers
                ):
                    extra_headers["Content-Encoding"] = "gzip"
            close_after = self.path in state.close_after_paths
            self._send(
                override.get("status", 200),
                raw,
                content_type,
                extra_headers,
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
            if route_path == "/v1/batch":
                if not isinstance(parsed_body, dict) or not isinstance(
                    parsed_body.get("steps"), list
                ):
                    return (
                        400,
                        {
                            "code": "INVALID_REQUEST",
                            "error": "steps (array) is required",
                        },
                        "application/json",
                    )
                steps = parsed_body["steps"]
                results = [
                    {
                        "index": position,
                        "action": step.get("action")
                        if isinstance(step, dict)
                        else None,
                        "ok": True,
                    }
                    for position, step in enumerate(steps)
                ]
                payload = {
                    "ok": True,
                    "completed_steps": len(steps),
                    "failed_step": None,
                    "results": results,
                }
                if parsed_body.get("return_ui_tree", True):
                    payload["ui_tree"] = state.ui_tree_payload
                return 200, payload, "application/json"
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

    def server_bind(self):
        # Avoid socket.getfqdn() reverse-DNS lookup from HTTPServer.server_bind.
        socketserver.TCPServer.server_bind(self)
        host, port = self.server_address[:2]
        self.server_name = host
        self.server_port = port


class MockPhoneTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        super().setUpClass()
        cls.httpd = MockPhoneServer(("127.0.0.1", 0), MockPhoneHandler)
        cls.port = cls.httpd.server_address[1]
        cls._server_thread = threading.Thread(
            target=cls.httpd.serve_forever,
            kwargs={"poll_interval": 0.005},
            daemon=True,
        )
        cls._server_thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls._server_thread.join(timeout=5)
        super().tearDownClass()

    def setUp(self) -> None:
        # Fresh state per test; the listening socket stays bound for speed.
        self.httpd.state = MockPhoneState()
        self.state = self.httpd.state
        self.mcp = mod.PhoneMCPServer(port=self.port)

    def tearDown(self) -> None:
        self.mcp.close()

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


class TestCompactFormattingAndTimeouts(unittest.TestCase):
    def test_compact_ui_tree_realistic_80_nodes_reduction_and_lossless(self) -> None:
        tree = make_realistic_ui_tree(80)
        original_snapshot = json.loads(json.dumps(tree))
        pretty = mod.pretty_json(tree)
        compact_dict = mod.compact_ui_tree(tree)
        compact = mod.format_ui_tree(tree, compact=True)

        self.assertEqual(tree, original_snapshot)
        self.assertNotIn("\n", compact)
        self.assertEqual(
            compact,
            json.dumps(compact_dict, ensure_ascii=False, separators=(",", ":")),
        )
        self.assertEqual(mod.format_ui_tree(tree, compact=False), pretty)
        self.assertEqual(mod.compact_ui_tree(compact_dict), compact_dict)
        self.assertEqual(mod.format_ui_tree(compact_dict, compact=True), compact)

        reduction = 1.0 - (len(compact) / len(pretty))
        self.assertGreaterEqual(
            reduction,
            0.70,
            f"expected >=70% reduction, got {reduction * 100:.2f}%",
        )

        # Gzip of the compact form is drastically smaller than pretty JSON.
        gzip_pretty = gzip.compress(pretty.encode("utf-8"))
        gzip_compact = gzip.compress(compact.encode("utf-8"))
        self.assertLess(len(gzip_compact), len(gzip_pretty))

        self.assertEqual(compact_dict["package"], tree["package"])
        self.assertEqual(compact_dict["window_title"], "Storefront")
        self.assertEqual(compact_dict["node_count"], 80)
        self.assertNotIn("truncated", compact_dict)
        self.assertEqual(
            compact_dict["windows"],
            [
                {
                    "package": "com.example.store",
                    "bounds": [0, 0, 1080, 2400],
                    "focused": True,
                    "active": True,
                },
                {"package": "com.android.systemui", "bounds": [0, 0, 1080, 96]},
                {
                    "package": "com.t3tools.t3code",
                    "bounds": [0, 1000, 1080, 2400],
                    "active": True,
                },
            ],
        )
        self.assertEqual(len(compact_dict["nodes"]), 80)

        allowed_keys = {
            "id",
            "text",
            "content_desc",
            "view_id",
            "class_name",
            "bounds",
            "flags",
        }
        prefixes = (
            "androidx.appcompat.widget.",
            "androidx.recyclerview.widget.",
            "android.widget.",
            "android.view.",
        )
        flag_fields = (
            ("clickable", "click"),
            ("editable", "edit"),
            ("scrollable", "scroll"),
            ("checked", "check"),
            ("focused", "focus"),
        )
        shortened_view_ids = 0
        for original, compact_node in zip(tree["nodes"], compact_dict["nodes"]):
            self.assertLessEqual(set(compact_node), allowed_keys)
            self.assertEqual(compact_node["id"], original["id"])
            for legacy in ("clickable", "editable", "scrollable", "checked", "focused"):
                self.assertNotIn(legacy, compact_node)
            if original["text"]:
                self.assertEqual(compact_node["text"], original["text"])
            else:
                self.assertNotIn("text", compact_node)
            if original["content_desc"]:
                self.assertEqual(
                    compact_node["content_desc"], original["content_desc"]
                )
            else:
                self.assertNotIn("content_desc", compact_node)
            self.assertEqual(compact_node["bounds"], original["bounds"])
            compact_class = compact_node["class_name"]
            self.assertTrue(original["class_name"].endswith(compact_class))
            for prefix in prefixes:
                self.assertFalse(compact_class.startswith(prefix))
            if original["view_id"]:
                compact_view_id = compact_node["view_id"]
                self.assertTrue(original["view_id"].endswith(compact_view_id))
                if original["view_id"].startswith(f"{tree['package']}:id/"):
                    self.assertTrue(compact_view_id.startswith(":id/"))
                    shortened_view_ids += 1
                # DeviceControlSelectors matches :id/<name> suffixes natively.
                self.assertTrue(
                    original["view_id"].lower().endswith(compact_view_id.lower())
                )
            else:
                self.assertNotIn("view_id", compact_node)
            expected_flags = [
                short for field, short in flag_fields if original[field]
            ]
            if expected_flags:
                self.assertEqual(compact_node["flags"], expected_flags)
            else:
                self.assertNotIn("flags", compact_node)
        self.assertGreater(shortened_view_ids, 40)

        # Empty/optional metadata is omitted; truncated=True is preserved.
        minimal = {
            "package": "com.example.empty",
            "window_title": "",
            "node_count": 0,
            "truncated": True,
            "windows": [],
            "nodes": [],
        }
        self.assertEqual(
            mod.compact_ui_tree(minimal),
            {
                "package": "com.example.empty",
                "node_count": 0,
                "truncated": True,
                "windows": [],
                "nodes": [],
            },
        )

    def test_compact_ui_tree_accepts_flags_list_and_non_prefixed_ids(self) -> None:
        tree = {
            "package": "com.example.app",
            "window_title": "Screen",
            "node_count": 2,
            "truncated": False,
            "nodes": [
                {
                    "id": "#1",
                    "text": "",
                    "content_desc": "Menu",
                    "view_id": "other.pkg:id/menu",
                    "class_name": "android.widget.TextView",
                    "bounds": [],
                    "clickable": False,
                    "editable": False,
                    "scrollable": False,
                    "checked": False,
                    "focused": False,
                },
                {
                    "id": "#2",
                    "flags": ["click", "check", "focused"],
                    "view_id": "com.example.app:id/menu",
                    "class_name": "android.view.View",
                    "bounds": [1, 2, 3, 4],
                },
            ],
        }
        compact = mod.compact_ui_tree(tree)
        self.assertEqual(
            compact,
            {
                "package": "com.example.app",
                "window_title": "Screen",
                "node_count": 2,
                "nodes": [
                    {
                        "id": "#1",
                        "content_desc": "Menu",
                        "view_id": "other.pkg:id/menu",
                        "class_name": "TextView",
                    },
                    {
                        "id": "#2",
                        "view_id": ":id/menu",
                        "class_name": "View",
                        "bounds": [1, 2, 3, 4],
                        "flags": ["click", "check", "focus"],
                    },
                ],
            },
        )

    def test_compact_batch_payload_strips_redundant_ok_and_compacts_trees(self) -> None:
        tree = make_realistic_ui_tree(6)
        payload = {
            "ok": True,
            "completed_steps": 2,
            "failed_step": None,
            "results": [
                {
                    "index": 0,
                    "action": "click",
                    "ok": True,
                    "status": 200,
                    "result": {"ok": True, "node_id": "#1", "matched_text": "Buy"},
                },
                {
                    "index": 1,
                    "action": "ui_tree",
                    "ok": True,
                    "status": 200,
                    "result": tree,
                },
            ],
            "ui_tree": tree,
        }
        snapshot = json.loads(json.dumps(payload))
        compact = mod.compact_batch_payload(payload)
        self.assertEqual(payload, snapshot)
        self.assertTrue(compact["ok"])
        self.assertEqual(
            compact["results"][0],
            {
                "index": 0,
                "action": "click",
                "status": 200,
                "result": {"node_id": "#1", "matched_text": "Buy"},
            },
        )
        self.assertEqual(
            compact["results"][1]["result"], mod.compact_ui_tree(tree)
        )
        self.assertEqual(compact["ui_tree"], mod.compact_ui_tree(tree))
        self.assertEqual(
            mod.format_batch_payload(payload, compact=False),
            mod.pretty_json(payload),
        )
        compact_text = mod.format_batch_payload(payload, compact=True)
        self.assertNotIn("\n", compact_text)
        self.assertEqual(json.loads(compact_text), compact)

    def test_compute_batch_timeout_rules(self) -> None:
        compute = mod._compute_batch_timeout
        self.assertEqual(mod.BATCH_HTTP_TIMEOUT_SECONDS, 90.0)
        self.assertEqual(
            compute({"steps": [{"action": "sleep", "ms": 1}]}), 90.0
        )
        self.assertEqual(compute({}), 90.0)
        self.assertEqual(compute({"steps": "bad"}), 90.0)

        # timeout_ms/wait_ms cap at 10s; ms caps at 3s; default is 2s/step.
        self.assertEqual(
            compute(
                {
                    "steps": [
                        {"action": "wait_for", "timeout_ms": 8000}
                    ]
                    * 8
                    + [{"action": "ui_tree"}]
                    * 5
                    + [{"action": "sleep", "ms": 1000}] * 2
                }
            ),
            106.0,
        )
        self.assertEqual(
            compute(
                {
                    "steps": [
                        {"action": "wait_for", "timeout_ms": 15000}
                    ]
                    * 10
                    + [{"action": "click", "wait_ms": 99999}] * 10
                }
            ),
            230.0,
        )
        self.assertEqual(
            compute({"steps": [{"action": "sleep", "ms": 10000}] * 25}),
            105.0,
        )
        self.assertEqual(
            compute(
                {
                    "steps": [
                        {"action": "wait_for", "timeout_ms": 10000}
                    ]
                    * 25
                }
            ),
            280.0,
        )
        self.assertEqual(
            compute(
                {
                    "steps": [
                        {"action": "click", "wait_ms": 8000, "ms": 2000}
                    ]
                    * 10
                }
            ),
            130.0,
        )
        # scroll_until = max_scrolls * (settle_ms + 300ms).
        self.assertEqual(
            compute(
                {
                    "steps": [
                        {
                            "action": "swipe",
                            "scroll_until": {"max_scrolls": 20, "settle_ms": 500},
                        }
                    ]
                    * 10
                }
            ),
            190.0,
        )
        self.assertEqual(
            compute(
                {
                    "steps": [
                        {"action": "scroll_until"}
                    ]
                    * 20
                }
            ),
            96.0,
        )

    def test_tcp_nodelay_ignores_non_tcp_socket_oserror(self) -> None:
        class FakeSocket:
            def settimeout(self, timeout):
                raise OSError("not a real socket")

            def setsockopt(self, *args):
                raise OSError("not a real socket")

        class FakeConn:
            def __init__(self):
                self.timeout = None
                self.sock = FakeSocket()

        client = mod.PhoneClient()
        conn = FakeConn()
        client._configure_socket(conn, 1.5)
        self.assertEqual(conn.timeout, 1.5)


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
            response["result"]["serverInfo"], {"name": "colab-phone", "version": "0.3.2"}
        )

        default_response = self.mcp.handle_message(
            {"jsonrpc": "2.0", "id": 2, "method": "initialize"}
        )
        self.assertEqual(default_response["result"]["protocolVersion"], "2024-11-05")

        empty_version = self.request("initialize", {"protocolVersion": ""}, request_id=3)
        self.assertEqual(empty_version["result"]["protocolVersion"], "2024-11-05")

    def test_server_version_batch_timeout_and_guidance_constants(self) -> None:
        self.assertEqual(mod.SERVER_VERSION, "0.3.2")
        self.assertEqual(mod.BATCH_HTTP_TIMEOUT_SECONDS, 90.0)
        self.assertIn("NODE_NOT_FOUND", mod.ERROR_GUIDANCE)
        self.assertIn("WAIT_TIMEOUT", mod.ERROR_GUIDANCE)
        self.assertIn("phone_ui_tree", mod.ERROR_GUIDANCE["NODE_NOT_FOUND"])
        self.assertIn("timeout_ms", mod.ERROR_GUIDANCE["WAIT_TIMEOUT"])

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
        self.assertEqual(len(tools), 13)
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
        self.assertEqual(set(ui_tree_props), {"window_package", "compact", "verbose"})
        self.assertEqual(ui_tree_props["window_package"]["type"], "string")
        self.assertEqual(ui_tree_props["compact"]["type"], "boolean")
        self.assertEqual(ui_tree_props["verbose"]["type"], "boolean")
        for name in EXPECTED_TOOL_NAMES:
            if name not in ("phone_type", "phone_key", "phone_media", "phone_run"):
                self.assertNotIn("required", by_name[name]["inputSchema"])

        click_props = by_name["phone_click"]["inputSchema"]["properties"]
        self.assertEqual(
            set(click_props),
            {
                "id",
                "x",
                "y",
                "long_click",
                "window_package",
                "view_id",
                "text",
                "text_contains",
                "content_desc",
                "index",
                "wait_ms",
            },
        )
        self.assertEqual(click_props["id"]["type"], "string")
        self.assertEqual(click_props["x"]["type"], "integer")
        self.assertEqual(click_props["y"]["type"], "integer")
        self.assertEqual(click_props["long_click"]["type"], "boolean")
        self.assertEqual(click_props["window_package"]["type"], "string")
        for key in ("view_id", "text", "text_contains", "content_desc"):
            self.assertEqual(click_props[key]["type"], "string")
        self.assertEqual(click_props["index"]["type"], "integer")
        self.assertEqual(click_props["index"]["minimum"], 0)
        self.assertEqual(click_props["wait_ms"]["type"], "integer")
        self.assertEqual(click_props["wait_ms"]["minimum"], 0)
        self.assertEqual(click_props["wait_ms"]["maximum"], 10000)

        type_schema = by_name["phone_type"]["inputSchema"]
        self.assertEqual(type_schema["required"], ["text"])
        type_props = type_schema["properties"]
        self.assertEqual(
            set(type_props),
            {
                "text",
                "id",
                "clear_first",
                "submit",
                "window_package",
                "view_id",
                "target_text",
                "text_contains",
                "content_desc",
                "index",
                "wait_ms",
            },
        )
        self.assertEqual(type_props["text"]["type"], "string")
        self.assertEqual(type_props["text"]["description"], "Text to type.")
        self.assertEqual(type_props["id"]["type"], "string")
        self.assertEqual(type_props["clear_first"]["type"], "boolean")
        self.assertEqual(type_props["submit"]["type"], "boolean")
        self.assertEqual(type_props["window_package"]["type"], "string")
        for key in ("view_id", "target_text", "text_contains", "content_desc"):
            self.assertEqual(type_props[key]["type"], "string")
        self.assertEqual(type_props["index"]["type"], "integer")
        self.assertEqual(type_props["index"]["minimum"], 0)
        self.assertEqual(type_props["wait_ms"]["type"], "integer")
        self.assertEqual(type_props["wait_ms"]["minimum"], 0)
        self.assertEqual(type_props["wait_ms"]["maximum"], 10000)

        swipe_props = by_name["phone_swipe"]["inputSchema"]["properties"]
        self.assertEqual(
            set(swipe_props),
            {
                "direction",
                "id",
                "x1",
                "y1",
                "x2",
                "y2",
                "duration_ms",
                "window_package",
                "prefer_accessibility_scroll",
            },
        )
        self.assertEqual(swipe_props["direction"]["enum"], ["up", "down", "left", "right"])
        for key in ("x1", "y1", "x2", "y2", "duration_ms"):
            self.assertEqual(swipe_props[key]["type"], "integer")
        self.assertEqual(swipe_props["id"]["type"], "string")
        self.assertEqual(swipe_props["window_package"]["type"], "string")
        self.assertEqual(swipe_props["prefer_accessibility_scroll"]["type"], "boolean")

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
        self.assertEqual(set(apps_props), {"query", "limit"})
        self.assertEqual(apps_props["query"]["type"], "string")
        self.assertEqual(apps_props["limit"]["type"], "integer")
        self.assertEqual(apps_props["limit"]["minimum"], 1)
        self.assertEqual(apps_props["limit"]["maximum"], 500)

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

        run_schema = by_name["phone_run"]["inputSchema"]
        self.assertEqual(run_schema["required"], ["steps"])
        run_props = run_schema["properties"]
        self.assertEqual(
            set(run_props),
            {
                "steps",
                "window_package",
                "return_ui_tree",
                "stop_on_error",
                "compact",
                "verbose",
            },
        )
        steps_prop = run_props["steps"]
        self.assertEqual(steps_prop["type"], "array")
        self.assertEqual(steps_prop["minItems"], 1)
        self.assertEqual(steps_prop["maxItems"], 25)
        self.assertEqual(steps_prop["items"], {"type": "object"})
        steps_description = steps_prop["description"]
        for token in (
            "open_app",
            "wait_for",
            "click",
            "type",
            "swipe",
            "key",
            "media",
            "clipboard_set",
            "done",
            "ui_tree",
            "sleep",
            "id",
            "view_id",
            "text",
            "target_text",
            "text_contains",
            "content_desc",
            "index",
            "window_package",
            "timeout_ms",
            "ms",
            "wait_ms",
            "scroll_until",
            "direction",
            "max_scrolls",
            "settle_ms",
            "click_when_found",
        ):
            self.assertIn(token, steps_description)
        self.assertEqual(run_props["window_package"]["type"], "string")
        self.assertEqual(run_props["return_ui_tree"]["type"], "boolean")
        self.assertEqual(run_props["stop_on_error"]["type"], "boolean")
        self.assertEqual(run_props["compact"]["type"], "boolean")
        self.assertEqual(run_props["verbose"]["type"], "boolean")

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
        self.assertEqual(payload, mod.compact_ui_tree(self.state.ui_tree_payload))
        self.assertNotIn("truncated", payload)
        self.assertEqual(self.state.requests[-1]["method"], "GET")
        self.assertEqual(self.state.requests[-1]["path"], "/v1/ui-tree")

        verbose = self.payload_of(
            self.mcp.call_tool("phone_ui_tree", {"verbose": True})
        )
        self.assertEqual(verbose, self.state.ui_tree_payload)
        explicit_compact_false = self.payload_of(
            self.mcp.call_tool("phone_ui_tree", {"compact": False})
        )
        self.assertEqual(explicit_compact_false, self.state.ui_tree_payload)
        # verbose overrides compact=true.
        verbose_wins = self.payload_of(
            self.mcp.call_tool("phone_ui_tree", {"compact": True, "verbose": True})
        )
        self.assertEqual(verbose_wins, self.state.ui_tree_payload)
        self.assertEqual(self.state.requests[-1]["path"], "/v1/ui-tree")

    def test_phone_ui_tree_window_package(self) -> None:
        payload = self.payload_of(
            self.mcp.call_tool(
                "phone_ui_tree",
                {"window_package": "com.example.app", "verbose": True},
            )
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
                "phone_ui_tree",
                {"window_package": "  com.example.app  ", "verbose": True},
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
            self.mcp.call_tool(
                "phone_ui_tree", {"window_package": package, "verbose": True}
            )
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
                    self.mcp.call_tool(
                        "phone_ui_tree", {"window_package": blank, "verbose": True}
                    )
                )
                self.assertNotIn("window_package", payload)
                self.assertEqual(self.state.requests[-1]["path"], "/v1/ui-tree")

        payload = self.payload_of(self.mcp.call_tool("phone_ui_tree", {}))
        self.assertNotIn("window_package", payload)
        self.assertEqual(self.state.requests[-1]["path"], "/v1/ui-tree")
        # compact/verbose are local formatting flags, never sent to the phone.
        for record in self.state.requests:
            self.assertNotIn("compact", record["path"])
            self.assertNotIn("verbose", record["path"])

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

    def test_phone_click_semantic_selectors_forward(self) -> None:
        cases = [
            {"view_id": "com.example.app:id/search"},
            {"text": "Search"},
            {"text_contains": "Sear"},
            {"content_desc": "Search field"},
            {"view_id": "com.example.app:id/item", "index": 2},
            {
                "view_id": "com.example.app:id/row",
                "text": "Settings",
                "text_contains": "Setting",
                "content_desc": "Settings row",
                "index": 0,
                "window_package": "com.example.app",
            },
        ]
        for args in cases:
            with self.subTest(args=args):
                payload = self.payload_of(self.mcp.call_tool("phone_click", args))
                self.assertTrue(payload["ok"])
                self.assertEqual(payload["endpoint"], "/v1/click")
                self.assertEqual(payload["received"], args)
                record = self.state.requests[-1]
                self.assertEqual(record["method"], "POST")
                self.assertEqual(record["path"], "/v1/click")
                self.assertEqual(record["body"], args)

    def test_phone_type_semantic_selectors_forward(self) -> None:
        cases = [
            {"text": "hello", "view_id": "com.example.app:id/search"},
            {"text": "hello", "target_text": "Search"},
            {"text": "hello", "text_contains": "Sear"},
            {"text": "hello", "content_desc": "Search field"},
            {"text": "hello", "view_id": "com.example.app:id/search", "index": 1},
            {
                "text": "typed text",
                "id": "node-1",
                "target_text": "Search",
                "view_id": "com.example.app:id/search",
                "text_contains": "Sea",
                "content_desc": "Search field",
                "index": 0,
                "clear_first": True,
                "submit": True,
                "window_package": "com.example.app",
            },
        ]
        for args in cases:
            with self.subTest(args=args):
                payload = self.payload_of(self.mcp.call_tool("phone_type", args))
                self.assertTrue(payload["ok"])
                self.assertEqual(payload["endpoint"], "/v1/type")
                self.assertEqual(payload["received"], args)
                record = self.state.requests[-1]
                self.assertEqual(record["method"], "POST")
                self.assertEqual(record["path"], "/v1/type")
                self.assertEqual(record["body"], args)

    def test_semantic_selector_validation(self) -> None:
        cases = [
            ("phone_click", {"index": -1}, "must be >= 0"),
            ("phone_type", {"text": "hi", "index": -1}, "must be >= 0"),
            ("phone_click", {"index": "1"}, "must be an integer"),
            ("phone_click", {"index": True}, "must be an integer"),
            ("phone_type", {"text": "hi", "index": 1.5}, "must be an integer"),
            ("phone_click", {"view_id": 42}, "must be a string"),
            ("phone_click", {"text": 42}, "must be a string"),
            ("phone_click", {"text_contains": []}, "must be a string"),
            ("phone_click", {"content_desc": False}, "must be a string"),
            ("phone_type", {"text": "hi", "view_id": None}, "must be a string"),
            ("phone_type", {"text": "hi", "target_text": 5}, "must be a string"),
            ("phone_type", {"text": "hi", "text_contains": 1}, "must be a string"),
            ("phone_type", {"text": "hi", "content_desc": []}, "must be a string"),
            ("phone_type", {"target_text": "Search"}, "Missing required argument"),
        ]
        for tool_name, args, expected in cases:
            with self.subTest(tool=tool_name, args=args):
                text = self.error_text(self.mcp.call_tool(tool_name, args))
                self.assertIn("INVALID_ARGUMENTS", text)
                self.assertIn(expected, text)
        self.assertEqual(self.state.requests, [])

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

    def test_phone_run_success(self) -> None:
        steps = [
            {"action": "open_app", "package": "com.example.app"},
            {"action": "wait_for", "text": "Welcome", "timeout_ms": 5000},
            {"action": "click", "text_contains": "Continue", "index": 0},
            {"action": "type", "target_text": "Search", "text": "hello"},
            {"action": "sleep", "ms": 100},
        ]
        args = {
            "steps": steps,
            "window_package": "com.example.app",
            "return_ui_tree": True,
            "stop_on_error": True,
        }
        payload = self.payload_of(self.mcp.call_tool("phone_run", args))
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["completed_steps"], len(steps))
        self.assertIsNone(payload["failed_step"])
        self.assertEqual(
            [result["action"] for result in payload["results"]],
            [step["action"] for step in steps],
        )
        self.assertEqual(
            payload["ui_tree"], mod.compact_ui_tree(self.state.ui_tree_payload)
        )
        for result in payload["results"]:
            self.assertNotIn("ok", result)
        record = self.state.requests[-1]
        self.assertEqual(record["method"], "POST")
        self.assertEqual(record["path"], "/v1/batch")
        self.assertEqual(record["content_type"], "application/json")
        self.assertEqual(record["body"], args)

        # Verbose returns the full unmodified payload as pretty JSON.
        verbose_payload = self.payload_of(
            self.mcp.call_tool("phone_run", {**args, "verbose": True})
        )
        self.assertEqual(verbose_payload["ui_tree"], self.state.ui_tree_payload)
        self.assertTrue(all("ok" in item for item in verbose_payload["results"]))
        verbose_text = self.mcp.call_tool("phone_run", {**args, "verbose": True})["content"][0]["text"]
        self.assertIn("\n", verbose_text)
        explicit_compact_false = self.payload_of(
            self.mcp.call_tool("phone_run", {**args, "compact": False})
        )
        self.assertEqual(
            explicit_compact_false["ui_tree"], self.state.ui_tree_payload
        )
        self.assertEqual(self.state.requests[-1]["body"], args)

        # Minimal call forwards only steps; defaults come from the phone API.
        minimal = {"steps": [{"action": "sleep", "ms": 1}]}
        payload = self.payload_of(self.mcp.call_tool("phone_run", minimal))
        self.assertIn("ui_tree", payload)
        self.assertEqual(self.state.requests[-1]["body"], minimal)

        # return_ui_tree=false is forwarded.
        payload = self.payload_of(
            self.mcp.call_tool(
                "phone_run",
                {"steps": [{"action": "sleep", "ms": 1}], "return_ui_tree": False},
            )
        )
        self.assertNotIn("ui_tree", payload)
        self.assertEqual(
            self.state.requests[-1]["body"],
            {"steps": [{"action": "sleep", "ms": 1}], "return_ui_tree": False},
        )

    def test_phone_run_structured_failure_preserves_payload(self) -> None:
        failure_body = {
            "code": "NODE_NOT_FOUND",
            "error": "step 2 (click) failed: no node matched text='Continue'",
            "completed_steps": 2,
            "failed_step": 2,
            "results": [
                {"index": 0, "action": "open_app", "ok": True},
                {"index": 1, "action": "wait_for", "ok": True},
                {
                    "index": 2,
                    "action": "click",
                    "ok": False,
                    "error": "NODE_NOT_FOUND",
                },
            ],
            "ui_tree": self.state.ui_tree_payload,
        }
        self.state.overrides[("POST", "/v1/batch")] = {
            "status": 422,
            "body": failure_body,
        }
        try:
            result = self.mcp.call_tool(
                "phone_run",
                {
                    "steps": [
                        {"action": "open_app"},
                        {"action": "wait_for"},
                        {"action": "click", "text": "Continue"},
                    ]
                },
            )
            text = self.error_text(result)
            self.assertIn("NODE_NOT_FOUND", text)
            self.assertIn("HTTP 422", text)
            self.assertIn("phone_ui_tree", text)
            self.assertIn("step 2 (click) failed", text)
            prefix, separator, payload_text = text.partition("\n\n")
            self.assertEqual(separator, "\n\n")
            self.assertTrue(prefix.startswith("NODE_NOT_FOUND (HTTP 422):"))
            self.assertEqual(
                json.loads(payload_text), mod.compact_batch_payload(failure_body)
            )
            for token in ("completed_steps", "failed_step", "results", "ui_tree"):
                self.assertIn(token, payload_text)
            self.assertNotIn("\n", payload_text)
        finally:
            self.state.overrides.pop(("POST", "/v1/batch"), None)

    def test_phone_run_wait_timeout_and_unstructured_error(self) -> None:
        timeout_body = {
            "code": "WAIT_TIMEOUT",
            "error": "no node matched within 3000ms",
            "completed_steps": 1,
            "failed_step": 1,
            "results": [
                {
                    "index": 1,
                    "action": "wait_for",
                    "ok": False,
                    "error": "WAIT_TIMEOUT",
                }
            ],
            "ui_tree": self.state.ui_tree_payload,
        }
        self.state.overrides[("POST", "/v1/batch")] = {
            "status": 408,
            "body": timeout_body,
        }
        try:
            text = self.error_text(
                self.mcp.call_tool(
                    "phone_run", {"steps": [{"action": "wait_for"}]}
                )
            )
            self.assertIn("WAIT_TIMEOUT", text)
            self.assertIn("HTTP 408", text)
            self.assertIn("timeout_ms", text)
            self.assertIn("no node matched within 3000ms", text)
            self.assertEqual(
                json.loads(text.partition("\n\n")[2]),
                mod.compact_batch_payload(timeout_body),
            )

            # No "results" key -> normal error mapping without JSON appendix.
            self.state.overrides[("POST", "/v1/batch")] = {
                "status": 403,
                "body": {"code": "DISARMED", "error": "remote control is not armed"},
            }
            text = self.error_text(
                self.mcp.call_tool(
                    "phone_run", {"steps": [{"action": "sleep", "ms": 1}]}
                )
            )
            self.assertIn("DISARMED", text)
            self.assertIn("HTTP 403", text)
            self.assertIn("Quick Settings Tile", text)
            self.assertNotIn("\n\n", text)
        finally:
            self.state.overrides.pop(("POST", "/v1/batch"), None)

    def test_phone_run_uses_batch_http_timeout(self) -> None:
        self.assertEqual(mod.BATCH_HTTP_TIMEOUT_SECONDS, 90.0)
        calls = []
        original_request = self.mcp.client.request

        def recording_request(method, path, json_body=None, timeout=None):
            calls.append(
                {
                    "method": method,
                    "path": path,
                    "json_body": json_body,
                    "timeout": timeout,
                }
            )
            return original_request(method, path, json_body, timeout=timeout)

        with mock.patch.object(
            self.mcp.client, "request", side_effect=recording_request
        ):
            result = self.mcp.call_tool(
                "phone_run", {"steps": [{"action": "sleep", "ms": 10}]}
            )
        self.assertFalse(result["isError"])
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0]["method"], "POST")
        self.assertEqual(calls[0]["path"], "/v1/batch")
        self.assertEqual(
            calls[0]["json_body"], {"steps": [{"action": "sleep", "ms": 10}]}
        )
        self.assertEqual(calls[0]["timeout"], mod.BATCH_HTTP_TIMEOUT_SECONDS)
        self.assertEqual(calls[0]["timeout"], 90.0)

    def test_phone_run_steps_validation(self) -> None:
        cases = [
            ("phone_run", {}, "Missing required argument"),
            ("phone_run", {"steps": []}, "at least 1"),
            (
                "phone_run",
                {"steps": [{"action": "sleep", "ms": 1}] * 26},
                "at most 25",
            ),
            ("phone_run", {"steps": "click"}, "must be an array"),
            ("phone_run", {"steps": {"action": "click"}}, "must be an array"),
            ("phone_run", {"steps": None}, "must be an array"),
            ("phone_run", {"steps": ["click"]}, "must be an object"),
            ("phone_run", {"steps": [{"action": "sleep"}, 2]}, "steps[1]"),
            (
                "phone_run",
                {"steps": [{"action": "sleep"}], "window_package": 42},
                "must be a string",
            ),
            (
                "phone_run",
                {"steps": [{"action": "sleep"}], "return_ui_tree": "yes"},
                "must be a boolean",
            ),
            (
                "phone_run",
                {"steps": [{"action": "sleep"}], "stop_on_error": 1},
                "must be a boolean",
            ),
            (
                "phone_run",
                {"steps": [{"action": "sleep"}], "compact": "yes"},
                "must be a boolean",
            ),
            (
                "phone_run",
                {"steps": [{"action": "sleep"}], "verbose": 1},
                "must be a boolean",
            ),
            (
                "phone_run",
                {"steps": [{"action": "sleep"}], "bogus": True},
                "Unknown argument",
            ),
        ]
        for tool_name, args, expected in cases:
            with self.subTest(args=args):
                text = self.error_text(self.mcp.call_tool(tool_name, args))
                self.assertIn("INVALID_ARGUMENTS", text)
                self.assertIn(expected, text)
        self.assertEqual(self.state.requests, [])

        # Exactly 25 steps is accepted (upper boundary).
        steps_25 = [{"action": "sleep", "ms": 1} for _ in range(25)]
        payload = self.payload_of(self.mcp.call_tool("phone_run", {"steps": steps_25}))
        self.assertEqual(payload["completed_steps"], 25)
        self.assertEqual(len(self.state.requests), 1)
        self.assertEqual(self.state.requests[-1]["body"], {"steps": steps_25})

    def test_client_timeout_override_applies_and_restores(self) -> None:
        client = mod.PhoneClient(port=self.port, timeout=5.0)
        try:
            response = client.request("GET", "/v1/status", timeout=12.5)
            self.assertEqual(response.status, 200)
            self.assertEqual(client.timeout, 5.0)
            self.assertIsNotNone(client._conn)
            self.assertEqual(client._conn.timeout, 5.0)
            self.assertIsNotNone(client._conn.sock)
            self.assertEqual(client._conn.sock.gettimeout(), 5.0)
        finally:
            client.close()

        # A tiny base timeout is overridden for a slow batch request.
        thin = mod.PhoneMCPServer(port=self.port, timeout=0.05)
        try:
            self.state.overrides[("POST", "/v1/batch")] = {
                "status": 200,
                "body": {
                    "ok": True,
                    "completed_steps": 1,
                    "failed_step": None,
                    "results": [{"index": 0, "action": "sleep", "ok": True}],
                },
                "delay": 0.12,
            }
            result = thin.call_tool(
                "phone_run", {"steps": [{"action": "sleep", "ms": 1}]}
            )
            self.assertFalse(result["isError"], result)
            self.assertEqual(thin.client.timeout, 0.05)
            self.assertEqual(thin.client._conn.timeout, 0.05)
            self.assertEqual(thin.client._conn.sock.gettimeout(), 0.05)
        finally:
            self.state.overrides.pop(("POST", "/v1/batch"), None)
            thin.close()

    def test_client_timeout_override_reports_effective_timeout(self) -> None:
        client = mod.PhoneClient(port=self.port, timeout=45.0)
        self.assertEqual(
            client._connection_detail(TimeoutError()), "timed out after 45s"
        )
        self.assertEqual(
            client._connection_detail(TimeoutError(), 90.0), "timed out after 90s"
        )
        try:
            self.state.overrides[("GET", "/v1/status")] = {
                "status": 200,
                "body": self.state.status_payload,
                "delay": 0.12,
            }
            with self.assertRaises(mod.PhoneConnectionError) as ctx:
                client.request("GET", "/v1/status", timeout=0.05)
            self.assertIn("timed out after 0.05s", str(ctx.exception))
            self.assertEqual(client.timeout, 45.0)
            self.assertIsNone(client._conn)
        finally:
            self.state.overrides.pop(("GET", "/v1/status"), None)
            client.close()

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

    def test_phone_clipboard_get_background_unavailable_403(self) -> None:
        message = (
            "Clipboard indisponível em segundo plano no Android 10+ "
            "(requer foco de janela)."
        )
        self.state.overrides[("GET", "/v1/clipboard")] = {
            "status": 403,
            "body": {
                "ok": False,
                "code": "CLIPBOARD_UNAVAILABLE",
                "error": message,
            },
        }
        try:
            result = self.mcp.call_tool("phone_clipboard", {"action": "get"})
        finally:
            self.state.overrides.pop(("GET", "/v1/clipboard"), None)
        text = self.error_text(result)
        self.assertIn("CLIPBOARD_UNAVAILABLE", text)
        self.assertIn("HTTP 403", text)
        self.assertIn(message, text)
        record = self.state.requests[-1]
        self.assertEqual(record["method"], "GET")
        self.assertEqual(record["path"], "/v1/clipboard")

    def test_keepalive_reuses_single_connection(self) -> None:
        for _ in range(3):
            self.assertFalse(self.mcp.call_tool("phone_status", {})["isError"])
        self.assertFalse(self.mcp.call_tool("phone_ui_tree", {})["isError"])
        self.assertFalse(self.mcp.call_tool("phone_click", {"x": 10, "y": 20})["isError"])
        self.assertEqual(self.state.connection_count, 1)
        self.assertEqual(
            [record["connection_id"] for record in self.state.requests], [1, 1, 1, 1, 1]
        )
        self.assertTrue(
            all(
                record["headers"].get("accept-encoding") == "gzip"
                for record in self.state.requests
            )
        )
        conn = self.mcp.client._conn
        self.assertIsNotNone(conn)
        self.assertIsNotNone(conn.sock)
        self.assertNotEqual(
            conn.sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY), 0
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

    def test_new_action_arguments_forwarded(self) -> None:
        click_args = {
            "text": "Continue",
            "wait_ms": 1500,
            "window_package": "com.example.app",
        }
        payload = self.payload_of(self.mcp.call_tool("phone_click", click_args))
        self.assertEqual(payload["received"], click_args)
        self.assertEqual(self.state.requests[-1]["body"], click_args)

        type_args = {"text": "hello", "view_id": ":id/search", "wait_ms": 0}
        payload = self.payload_of(self.mcp.call_tool("phone_type", type_args))
        self.assertEqual(payload["received"], type_args)
        self.assertEqual(self.state.requests[-1]["body"], type_args)

        for prefer in (True, False):
            with self.subTest(prefer=prefer):
                swipe_args = {
                    "direction": "up",
                    "prefer_accessibility_scroll": prefer,
                }
                payload = self.payload_of(
                    self.mcp.call_tool("phone_swipe", swipe_args)
                )
                self.assertEqual(payload["received"], swipe_args)
                self.assertEqual(self.state.requests[-1]["body"], swipe_args)
                self.assertEqual(self.state.requests[-1]["path"], "/v1/swipe")
        self.assertTrue(
            all(
                record["headers"].get("accept-encoding") == "gzip"
                for record in self.state.requests
            )
        )

    def test_phone_list_apps_limit(self) -> None:
        payload = self.payload_of(
            self.mcp.call_tool("phone_list_apps", {"limit": 2})
        )
        self.assertEqual(
            [app["name"] for app in payload["apps"]], ["Chrome", "YouTube"]
        )
        self.assertEqual(payload["count"], 4)
        self.assertEqual(payload["total"], 4)
        self.assertNotIn("query", payload)

        payload = self.payload_of(
            self.mcp.call_tool(
                "phone_list_apps", {"query": "android", "limit": 2}
            )
        )
        self.assertEqual(
            [app["name"] for app in payload["apps"]], ["Chrome", "YouTube"]
        )
        self.assertEqual(payload["count"], 3)
        self.assertEqual(payload["total"], 4)
        self.assertEqual(payload["query"], "android")

        payload = self.payload_of(
            self.mcp.call_tool(
                "phone_list_apps", {"query": "android", "limit": 500}
            )
        )
        self.assertEqual(
            [app["name"] for app in payload["apps"]],
            ["Chrome", "YouTube", "Settings"],
        )
        self.assertEqual(payload["count"], 3)
        self.assertEqual(payload["total"], 4)

        payload = self.payload_of(
            self.mcp.call_tool(
                "phone_list_apps", {"query": "zzz-no-match", "limit": 1}
            )
        )
        self.assertEqual(payload["apps"], [])
        self.assertEqual(payload["count"], 0)
        self.assertEqual(payload["total"], 4)

        self.assertEqual(len(self.state.requests), 4)
        self.assertTrue(
            all(
                record["method"] == "GET" and record["path"] == "/v1/apps"
                for record in self.state.requests
            )
        )

    def test_gzip_negotiation_and_corrupt_gzip(self) -> None:
        self.state.overrides[("GET", "/v1/status")] = {
            "status": 200,
            "body": self.state.status_payload,
            "gzip": True,
        }
        payload = self.payload_of(self.mcp.call_tool("phone_status", {}))
        self.assertEqual(payload, self.state.status_payload)
        self.assertEqual(
            self.state.requests[-1]["headers"].get("accept-encoding"), "gzip"
        )

        # Direct client request transparently decompresses and keeps metadata.
        response = self.mcp.client.request("GET", "/v1/status")
        self.assertEqual(response.status, 200)
        self.assertEqual(response.content_type, "application/json")
        self.assertEqual(
            json.loads(response.body.decode("utf-8")), self.state.status_payload
        )

        # Content-Encoding matching is case-insensitive.
        compressed = gzip.compress(
            json.dumps(self.state.status_payload).encode("utf-8")
        )
        self.state.overrides[("GET", "/v1/status")] = {
            "status": 200,
            "body": compressed,
            "content_type": "application/json",
            "headers": {"Content-Encoding": "GZip"},
        }
        payload = self.payload_of(self.mcp.call_tool("phone_status", {}))
        self.assertEqual(payload, self.state.status_payload)

        # Gzip-compressed batch response compacts ui_tree normally.
        tree = make_realistic_ui_tree(80)
        batch_body = {
            "ok": True,
            "completed_steps": 1,
            "failed_step": None,
            "results": [{"index": 0, "action": "sleep", "ok": True}],
            "ui_tree": tree,
        }
        self.state.overrides[("POST", "/v1/batch")] = {
            "status": 200,
            "body": batch_body,
            "gzip": True,
        }
        result = self.mcp.call_tool(
            "phone_run", {"steps": [{"action": "sleep", "ms": 5}]}
        )
        self.assertFalse(result["isError"], result)
        parsed = json.loads(result["content"][0]["text"])
        self.assertEqual(parsed["ui_tree"], mod.compact_ui_tree(tree))
        self.assertNotIn("ok", parsed["results"][0])
        self.assertEqual(
            self.state.requests[-1]["headers"].get("accept-encoding"), "gzip"
        )
        self.assertEqual(
            self.state.requests[-1]["body"], {"steps": [{"action": "sleep", "ms": 5}]}
        )

        # Corrupt gzip fails cleanly with INVALID_RESPONSE and no crash.
        self.state.overrides[("GET", "/v1/status")] = {
            "status": 200,
            "body": b"not a gzip payload",
            "headers": {"Content-Encoding": "gzip"},
        }
        text = self.error_text(self.mcp.call_tool("phone_status", {}))
        self.assertIn("INVALID_RESPONSE", text)
        self.assertIn("gzip", text.lower())
        with self.assertRaises(mod.PhoneAPIError) as ctx:
            self.mcp.client.request("GET", "/v1/status")
        self.assertEqual(ctx.exception.code, "INVALID_RESPONSE")

        # Restoring a valid response keeps the kept-alive client usable.
        self.state.overrides[("GET", "/v1/status")] = {
            "status": 200,
            "body": self.state.status_payload,
            "gzip": True,
        }
        payload = self.payload_of(self.mcp.call_tool("phone_status", {}))
        self.assertEqual(payload, self.state.status_payload)

    def test_post_stale_connection_is_not_replayed(self) -> None:
        warmup = self.mcp.call_tool("phone_status", {})
        self.assertEqual(self.payload_of(warmup), self.state.status_payload)
        self.assertEqual(self.state.connection_count, 1)

        self.state.abort_paths.add(("POST", "/v1/click"))
        try:
            result = self.mcp.call_tool("phone_click", {"x": 10, "y": 20})
        finally:
            self.state.abort_paths.discard(("POST", "/v1/click"))
        text = self.error_text(result)
        self.assertIn("TUNNEL_UNREACHABLE", text)
        self.assertIn("connection dropped after request was sent", text)
        self.assertIn("may have already executed on the phone", text)
        # No silent replay: only the GET and the single POST reached the phone,
        # and the client did not open a second connection to retry the POST.
        self.assertEqual(self.state.connection_count, 1)
        self.assertEqual(
            [(record["method"], record["path"]) for record in self.state.requests],
            [("GET", "/v1/status"), ("POST", "/v1/click")],
        )

        # A later safe GET reconnects and succeeds.
        followup = self.mcp.call_tool("phone_status", {})
        self.assertFalse(followup["isError"], followup)
        self.assertEqual(self.state.connection_count, 2)

    def test_cannot_send_request_post_retries_once(self) -> None:
        client = mod.PhoneClient(port=self.port)
        try:
            response = client.request("GET", "/v1/status")
            self.assertEqual(response.status, 200)
            self.assertEqual(self.state.connection_count, 1)

            calls: list[tuple[str, str]] = []
            original_request = http.client.HTTPConnection.request

            def flaky_request(conn, method, path, body=None, headers=None):
                calls.append((method, path))
                if len(calls) == 1:
                    raise http.client.CannotSendRequest("Request-sent")
                return original_request(conn, method, path, body=body, headers=headers)

            with mock.patch.object(
                http.client.HTTPConnection, "request", flaky_request
            ):
                response = client.request("POST", "/v1/click", {"x": 3, "y": 4})
            self.assertEqual(response.status, 200)
            self.assertEqual(len(calls), 2)
            # Nothing hit the wire on the failed attempt: exactly one POST arrived.
            posts = [
                record
                for record in self.state.requests
                if record["path"] == "/v1/click"
            ]
            self.assertEqual(len(posts), 1)
            self.assertEqual(posts[0]["body"], {"x": 3, "y": 4})
            self.assertEqual(self.state.connection_count, 2)
        finally:
            client.close()

    def test_phone_ui_tree_realistic_compact_and_verbose(self) -> None:
        tree = make_realistic_ui_tree(80)
        self.state.overrides[("GET", "/v1/ui-tree")] = {
            "status": 200,
            "body": tree,
        }
        result = self.mcp.call_tool("phone_ui_tree", {})
        self.assertFalse(result["isError"], result)
        compact_text = result["content"][0]["text"]
        self.assertNotIn("\n", compact_text)
        self.assertEqual(json.loads(compact_text), mod.compact_ui_tree(tree))

        verbose_result = self.mcp.call_tool("phone_ui_tree", {"verbose": True})
        verbose_text = verbose_result["content"][0]["text"]
        self.assertEqual(verbose_text, mod.pretty_json(tree))
        self.assertEqual(json.loads(verbose_text), tree)

        compact_false = self.mcp.call_tool("phone_ui_tree", {"compact": False})
        self.assertEqual(compact_false["content"][0]["text"], mod.pretty_json(tree))

        reduction = 1.0 - len(compact_text) / len(verbose_text)
        self.assertGreaterEqual(reduction, 0.70)
        self.assertTrue(
            all(record["path"] == "/v1/ui-tree" for record in self.state.requests)
        )

    def test_phone_run_scroll_until_forwarding_and_dynamic_timeout(self) -> None:
        steps = [
            {"action": "wait_for", "text": f"Item {index}", "timeout_ms": 8000}
            for index in range(8)
        ] + [
            {
                "action": "scroll_until",
                "view_id": ":id/product",
                "text": "Widget",
                "text_contains": "Wid",
                "content_desc": "Product row",
                "direction": "forward",
                "max_scrolls": 15,
                "settle_ms": 500,
                "click_when_found": True,
            },
            {
                "action": "scroll_until",
                "text_contains": "More",
                "direction": "forward",
                "max_scrolls": 15,
                "settle_ms": 500,
            },
            {"action": "click", "text": "Buy", "wait_ms": 750},
        ]
        calls = []
        original_request = self.mcp.client.request

        def recording_request(method, path, json_body=None, timeout=None):
            calls.append(
                {
                    "method": method,
                    "path": path,
                    "json_body": json_body,
                    "timeout": timeout,
                }
            )
            return original_request(method, path, json_body, timeout=timeout)

        with mock.patch.object(
            self.mcp.client, "request", side_effect=recording_request
        ):
            result = self.mcp.call_tool(
                "phone_run",
                {"steps": steps, "compact": True, "verbose": False},
            )
        self.assertFalse(result["isError"], result)
        self.assertEqual(len(calls), 1)
        # 8*8s wait_for + 2*(15*(500+300)ms) + 0.75s click = 88.75s + 30s.
        self.assertAlmostEqual(calls[0]["timeout"], 118.75)
        self.assertEqual(calls[0]["method"], "POST")
        self.assertEqual(calls[0]["path"], "/v1/batch")
        self.assertEqual(calls[0]["json_body"], {"steps": steps})
        self.assertEqual(self.state.requests[-1]["body"], {"steps": steps})
        self.assertEqual(
            self.state.requests[-1]["body"]["steps"][8],
            steps[8],
        )
        payload = json.loads(result["content"][0]["text"])
        self.assertEqual(
            payload["ui_tree"], mod.compact_ui_tree(self.state.ui_tree_payload)
        )
        self.assertNotIn("ok", payload["results"][0])

    def test_phone_run_compact_nested_results_and_ui_tree(self) -> None:
        tree = make_realistic_ui_tree(80)
        batch_body = {
            "ok": True,
            "completed_steps": 2,
            "failed_step": None,
            "results": [
                {
                    "index": 0,
                    "action": "click",
                    "ok": True,
                    "status": 200,
                    "result": {
                        "ok": True,
                        "node_id": "#1",
                        "matched_text": "Buy",
                    },
                },
                {
                    "index": 1,
                    "action": "ui_tree",
                    "ok": True,
                    "status": 200,
                    "result": tree,
                },
            ],
            "ui_tree": tree,
        }
        self.state.overrides[("POST", "/v1/batch")] = {
            "status": 200,
            "body": batch_body,
        }
        steps = [{"action": "click", "text": "Buy"}, {"action": "ui_tree"}]
        result = self.mcp.call_tool("phone_run", {"steps": steps})
        self.assertFalse(result["isError"], result)
        text = result["content"][0]["text"]
        self.assertNotIn("\n", text)
        parsed = json.loads(text)
        self.assertEqual(parsed, mod.compact_batch_payload(batch_body))
        self.assertNotIn("ok", parsed["results"][0])
        self.assertNotIn("ok", parsed["results"][0]["result"])
        self.assertEqual(parsed["results"][1]["result"], mod.compact_ui_tree(tree))
        self.assertEqual(parsed["ui_tree"], mod.compact_ui_tree(tree))
        self.assertLess(len(text), len(mod.pretty_json(batch_body)) * 0.35)

        verbose_text = self.mcp.call_tool(
            "phone_run", {"steps": steps, "verbose": True}
        )["content"][0]["text"]
        self.assertEqual(verbose_text, mod.pretty_json(batch_body))
        self.assertEqual(json.loads(verbose_text), batch_body)

        compact_false = self.mcp.call_tool(
            "phone_run", {"steps": steps, "compact": False}
        )
        self.assertEqual(
            compact_false["content"][0]["text"], mod.pretty_json(batch_body)
        )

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
            ("phone_list_apps", {"limit": 0}, "must be >= 1"),
            ("phone_list_apps", {"limit": 501}, "must be <= 500"),
            ("phone_list_apps", {"limit": "10"}, "must be an integer"),
            ("phone_list_apps", {"limit": True}, "must be an integer"),
            ("phone_click", {"wait_ms": -1}, "must be >= 0"),
            ("phone_click", {"wait_ms": 10001}, "must be <= 10000"),
            ("phone_click", {"wait_ms": "50"}, "must be an integer"),
            ("phone_type", {"text": "x", "wait_ms": 10001}, "must be <= 10000"),
            ("phone_type", {"text": "x", "wait_ms": True}, "must be an integer"),
            ("phone_swipe", {"prefer_accessibility_scroll": "yes"}, "must be a boolean"),
            ("phone_ui_tree", {"compact": "no"}, "must be a boolean"),
            ("phone_ui_tree", {"verbose": 1}, "must be a boolean"),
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
    def invoke_subprocess(
        self,
        *args: str,
        extra_env: dict[str, str] | None = None,
        stdin_text: str | None = None,
    ) -> subprocess.CompletedProcess:
        env = os.environ.copy()
        env.pop("COLAB_PHONE_PORT", None)
        if extra_env:
            env.update(extra_env)
        command = [sys.executable, str(SCRIPT), *args]
        if stdin_text is None:
            return subprocess.run(
                command,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=20,
                env=env,
            )
        return subprocess.run(
            command,
            input=stdin_text,
            capture_output=True,
            text=True,
            timeout=20,
            env=env,
        )

    def invoke_main(
        self,
        *args: str,
        extra_env: dict[str, str] | None = None,
        stdin_text: str | None = None,
    ) -> subprocess.CompletedProcess:
        stdout = io.StringIO()
        stderr = io.StringIO()
        old_env = os.environ.get("COLAB_PHONE_PORT")
        try:
            os.environ.pop("COLAB_PHONE_PORT", None)
            if extra_env:
                os.environ.update(extra_env)
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                try:
                    if stdin_text is not None:
                        with mock.patch.object(sys, "stdin", io.StringIO(stdin_text)):
                            code = mod.main(list(args))
                    else:
                        code = mod.main(list(args))
                except SystemExit as exc:
                    code = exc.code if isinstance(exc.code, int) else 1
        finally:
            if old_env is None:
                os.environ.pop("COLAB_PHONE_PORT", None)
            else:
                os.environ["COLAB_PHONE_PORT"] = old_env
        return subprocess.CompletedProcess(
            list(args), int(code), stdout.getvalue(), stderr.getvalue()
        )

    def test_cli_status_success(self) -> None:
        # Real subprocess smoke test for stdio/CLI execution.
        proc = self.invoke_subprocess(
            "--port", str(self.port), "--cli", "phone_status"
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        result = json.loads(proc.stdout)
        self.assertFalse(result["isError"])
        payload = json.loads(result["content"][0]["text"])
        self.assertEqual(payload, self.state.status_payload)

    def test_cli_with_json_args_and_post(self) -> None:
        # Real subprocess smoke tests for JSON args and POST through the CLI.
        proc = self.invoke_subprocess(
            "--port", str(self.port), "--cli", "phone_list_apps", '{"query": "bank"}'
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        result = json.loads(proc.stdout)
        self.assertFalse(result["isError"])
        payload = json.loads(result["content"][0]["text"])
        self.assertEqual([app["name"] for app in payload["apps"]], ["MyBank"])

        proc = self.invoke_main(
            "--port", str(self.port), "--cli", "phone_key", '{"key": "home"}'
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertFalse(json.loads(proc.stdout)["isError"])
        self.assertEqual(self.state.requests[-1]["path"], "/v1/key")
        self.assertEqual(self.state.requests[-1]["body"], {"key": "home"})

    def test_cli_env_port_and_cli_port_precedence(self) -> None:
        proc = self.invoke_main(
            "--cli", "phone_status", extra_env={"COLAB_PHONE_PORT": str(self.port)}
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        result = json.loads(proc.stdout)
        self.assertFalse(result["isError"])

        # --port overrides COLAB_PHONE_PORT (even if the env value is invalid).
        proc = self.invoke_main(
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
        proc = self.invoke_main("--port", str(self.port), "--cli", "phone_status")
        self.assertEqual(proc.returncode, 1)
        result = json.loads(proc.stdout)
        self.assertTrue(result["isError"])
        text = result["content"][0]["text"]
        self.assertIn("DISARMED", text)
        self.assertIn("HTTP 403", text)

        proc = self.invoke_main("--port", str(self.port), "--cli", "phone_nope")
        self.assertEqual(proc.returncode, 1)
        result = json.loads(proc.stdout)
        self.assertTrue(result["isError"])
        self.assertIn("Unknown tool", result["content"][0]["text"])

    def test_cli_connection_refused_exit_code(self) -> None:
        unused_port = self.unused_port()
        proc = self.invoke_main("--port", str(unused_port), "--cli", "phone_status")
        self.assertEqual(proc.returncode, 1)
        result = json.loads(proc.stdout)
        self.assertTrue(result["isError"])
        text = result["content"][0]["text"]
        self.assertIn("TUNNEL_UNREACHABLE", text)
        self.assertIn(f"127.0.0.1:{unused_port}", text)

    def test_cli_argument_errors_exit_2(self) -> None:
        proc = self.invoke_main("--port", str(self.port), "--cli", "phone_status", "{bad")
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(proc.stdout, "")
        self.assertIn("invalid JSON", proc.stderr)

        proc = self.invoke_main("--port", str(self.port), "--cli", "phone_status", "[1, 2]")
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(proc.stdout, "")
        self.assertIn("must be a JSON object", proc.stderr)

        proc = self.invoke_main(
            "--port", str(self.port), "--cli", "phone_status", "{}", "extra"
        )
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(proc.stdout, "")
        self.assertIn("--cli", proc.stderr)

    def test_cli_run_steps_json_array(self) -> None:
        steps = [
            {"action": "open_app", "package": "com.example.app"},
            {"action": "click", "text": "Continue"},
        ]
        proc = self.invoke_main(
            "--port", str(self.port), "run", "--steps-json", json.dumps(steps)
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        result = json.loads(proc.stdout)
        self.assertFalse(result["isError"])
        payload = json.loads(result["content"][0]["text"])
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["completed_steps"], 2)
        self.assertIn("ui_tree", payload)
        record = self.state.requests[-1]
        self.assertEqual(record["method"], "POST")
        self.assertEqual(record["path"], "/v1/batch")
        self.assertEqual(record["body"], {"steps": steps})

    def test_cli_run_object_and_flag_overrides(self) -> None:
        batch = {
            "steps": [{"action": "click", "text": "Go"}],
            "window_package": "com.old.app",
            "return_ui_tree": True,
            "stop_on_error": True,
        }
        proc = self.invoke_main(
            "--port",
            str(self.port),
            "run",
            "--steps-json",
            json.dumps(batch),
            "--window-package",
            "com.new.app",
            "--no-ui-tree",
            "--continue-on-error",
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        result = json.loads(proc.stdout)
        self.assertFalse(result["isError"])
        payload = json.loads(result["content"][0]["text"])
        self.assertNotIn("ui_tree", payload)
        self.assertEqual(
            self.state.requests[-1]["body"],
            {
                "steps": batch["steps"],
                "window_package": "com.new.app",
                "return_ui_tree": False,
                "stop_on_error": False,
            },
        )

        # Without override flags, the object fields are forwarded unchanged.
        proc = self.invoke_main(
            "--port", str(self.port), "run", "--steps-json", json.dumps(batch)
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertFalse(json.loads(proc.stdout)["isError"])
        self.assertEqual(self.state.requests[-1]["body"], batch)

        # Flags also work when the object omits optional fields.
        minimal = {"steps": [{"action": "sleep", "ms": 5}]}
        proc = self.invoke_main(
            "--port",
            str(self.port),
            "run",
            "--steps-json",
            json.dumps(minimal),
            "--window-package",
            "com.example.app",
            "--no-ui-tree",
            "--continue-on-error",
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(
            self.state.requests[-1]["body"],
            {
                "steps": minimal["steps"],
                "window_package": "com.example.app",
                "return_ui_tree": False,
                "stop_on_error": False,
            },
        )

    def test_cli_run_reads_stdin(self) -> None:
        steps = [{"action": "key", "key": "home"}]
        proc = self.invoke_main(
            "--port", str(self.port), "run", stdin_text=json.dumps(steps)
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        result = json.loads(proc.stdout)
        self.assertFalse(result["isError"])
        payload = json.loads(result["content"][0]["text"])
        self.assertEqual(payload["completed_steps"], 1)
        self.assertEqual(self.state.requests[-1]["body"], {"steps": steps})

        batch = {
            "steps": [{"action": "wait_for", "text": "Done", "timeout_ms": 1000}],
            "window_package": "com.example.app",
            "return_ui_tree": False,
            "stop_on_error": False,
        }
        proc = self.invoke_main(
            "--port",
            str(self.port),
            "run",
            "--window-package",
            "com.override.app",
            stdin_text=json.dumps(batch),
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        result = json.loads(proc.stdout)
        self.assertFalse(result["isError"])
        payload = json.loads(result["content"][0]["text"])
        self.assertNotIn("ui_tree", payload)
        expected = dict(batch)
        expected["window_package"] = "com.override.app"
        self.assertEqual(self.state.requests[-1]["body"], expected)

    def test_cli_run_invalid_json_and_usage_exit_2(self) -> None:
        cases = [
            (["run", "--steps-json", "{bad"], None, "invalid JSON"),
            (["run"], "{not valid json", "invalid JSON"),
            (["run"], "", "invalid JSON"),
            (
                ["run", "--steps-json", "42"],
                None,
                "must be an array of steps or an object",
            ),
            (
                ["run", "--steps-json", '"hello"'],
                None,
                "must be an array of steps or an object",
            ),
            (["run", "--steps-json", "{}"], None, "must contain a 'steps' array"),
        ]
        for extra_args, stdin_text, expected in cases:
            with self.subTest(args=extra_args, stdin=stdin_text):
                proc = self.invoke_main(
                    "--port", str(self.port), *extra_args, stdin_text=stdin_text
                )
                self.assertEqual(proc.returncode, 2, proc.stderr)
                self.assertEqual(proc.stdout, "")
                self.assertIn(expected, proc.stderr)
        self.assertEqual(self.state.requests, [])

    def test_cli_run_tool_error_exit_1(self) -> None:
        failure_body = {
            "code": "NODE_NOT_FOUND",
            "error": "no node matched",
            "completed_steps": 0,
            "failed_step": 0,
            "results": [
                {
                    "index": 0,
                    "action": "click",
                    "ok": False,
                    "error": "NODE_NOT_FOUND",
                }
            ],
            "ui_tree": self.state.ui_tree_payload,
        }
        self.state.overrides[("POST", "/v1/batch")] = {
            "status": 400,
            "body": failure_body,
        }
        try:
            proc = self.invoke_main(
                "--port",
                str(self.port),
                "run",
                "--steps-json",
                json.dumps([{"action": "click", "text": "Missing"}]),
            )
            self.assertEqual(proc.returncode, 1)
            result = json.loads(proc.stdout)
            self.assertTrue(result["isError"])
            text = result["content"][0]["text"]
            self.assertIn("NODE_NOT_FOUND", text)
            self.assertIn("HTTP 400", text)
            self.assertIn('"failed_step":0', text)
            self.assertIn('"ui_tree"', text)
            _, _, payload_text = text.partition("\n\n")
            self.assertNotIn("\n", payload_text)
            self.assertEqual(
                json.loads(payload_text), mod.compact_batch_payload(failure_body)
            )
        finally:
            self.state.overrides.pop(("POST", "/v1/batch"), None)

        # Invalid steps also exit 1 through the normal tool error path.
        proc = self.invoke_main(
            "--port", str(self.port), "run", "--steps-json", "[]"
        )
        self.assertEqual(proc.returncode, 1)
        result = json.loads(proc.stdout)
        self.assertTrue(result["isError"])
        self.assertIn("INVALID_ARGUMENTS", result["content"][0]["text"])

    def test_cli_invalid_port_env_exit_2(self) -> None:
        proc = self.invoke_main(
            "--cli", "phone_status", extra_env={"COLAB_PHONE_PORT": "not-a-port"}
        )
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(proc.stdout, "")
        self.assertIn("Invalid port", proc.stderr)

        proc = self.invoke_main(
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
        stdin = io.StringIO("\n".join(lines) + "\n")
        stdout = io.StringIO()
        stderr = io.StringIO()
        server = mod.PhoneMCPServer(port=self.port)
        try:
            with contextlib.redirect_stderr(stderr):
                server.serve_stdio(stdin=stdin, stdout=stdout)
        finally:
            server.close()
        return 0, stdout.getvalue(), stderr.getvalue()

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
        self.assertEqual(init["serverInfo"], {"name": "colab-phone", "version": "0.3.2"})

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
