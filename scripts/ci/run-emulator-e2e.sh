#!/usr/bin/env bash
# Android emulator E2E runner + evidence collector for colab-tunnel.
#
# Layer 1: JVM/Robolectric unit tests + S23 Compose visual snapshots.
# Layer 2: Instrumented E2E tests on a booted Android emulator (API 37 x86_64).
#
# Evidence (screenshots, screen recording, logcat, JUnit XML and visual-report.md)
# is always collected from an EXIT trap, while the real non-zero exit status of
# Layer 1 / Layer 2 failures (or missing expected evidence) is preserved.
#
# Set SKIP_UNIT_TESTS=1 (or pass --skip-unit-tests) to run Layer 2 only (used by
# the CI emulator job, where Layer 1 runs in the Build Android APK job).
#
# Set PARALLEL_EMULATOR=1 (or pass --parallel-emulator) for the turbo CI mode:
# boot a local 4-core AVD concurrently with a single Gradle assembleDebug +
# assembleDebugAndroidTest build, install both APKs directly with adb, run
# am instrument directly, and parse the raw instrumentation output into JUnit
# XML (fail-closed). Default PARALLEL_EMULATOR=0 preserves the external
# emulator / connectedDebugAndroidTest workflow for local development.

set -euo pipefail

SKIP_UNIT_TESTS="${SKIP_UNIT_TESTS:-0}"
PARALLEL_EMULATOR="${PARALLEL_EMULATOR:-0}"
for arg in "$@"; do
  case "$arg" in
    --skip-unit-tests)
      SKIP_UNIT_TESTS=1
      ;;
    --parallel-emulator)
      PARALLEL_EMULATOR=1
      ;;
    --no-parallel-emulator)
      PARALLEL_EMULATOR=0
      ;;
    *)
      echo "Unknown argument: $arg" >&2
      exit 2
      ;;
  esac
done

ARTIFACTS_DIR="$PWD/e2e-artifacts"
SNAPSHOT_DIR="$ARTIFACTS_DIR/local-s23-snapshots"
EMULATOR_DIR="$ARTIFACTS_DIR/emulator"
REPORTS_DIR="$ARTIFACTS_DIR/reports"
UNIT_REPORT_DIR="$REPORTS_DIR/unit"
CONNECTED_REPORT_DIR="$REPORTS_DIR/connected"
REPORT_MD="$ARTIFACTS_DIR/visual-report.md"

APP_ID="dev.lgwacker.colabtunnel"
ACCESSIBILITY_SERVICE_COMPONENT="${APP_ID}/dev.lgwacker.colabtunnel.devicecontrol.DeviceControlAccessibilityService"
DEVICE_SCREENSHOT_DIR="/sdcard/Android/data/${APP_ID}/files/e2e-screenshots"
DEVICE_PERSISTENT_SCREENSHOT_DIR="/data/local/tmp/colabtunnel-e2e"
DEVICE_VIDEO_PATH="/sdcard/e2e-run.mp4"

EXPECTED_SNAPSHOTS=(
  "01-onboarding.png"
  "02-dashboard-connected.png"
  "03-dashboard-standby.png"
  "04-settings-sheet.png"
  "05-dashboard-device-control-armed.png"
  "06-device-control-onboarding.png"
  "07-device-control-security-audit.png"
  "08-device-control-security-controls.png"
  "09-dashboard-device-control-disarmed-on-demand.png"
)

UNIT_EXIT=0
E2E_EXIT=0
SCREENRECORD_PID=""
EMULATOR_PID=""
DEVICE_MODEL="unavailable"
DEVICE_RELEASE="unavailable"
DEVICE_API="unavailable"
DEVICE_ABI="unavailable"
DEVICE_WM_SIZE="unavailable"

copy_xml_results() {
  local dest="$1"
  shift
  mkdir -p "$dest"
  local src
  for src in "$@"; do
    if [[ -d "$src" ]]; then
      find "$src" -maxdepth 1 -type f -name '*.xml' -exec cp -f {} "$dest/" \; 2>/dev/null || true
    fi
  done
}

collect_evidence() {
  local exit_code=$?
  trap - EXIT
  set +e

  echo "Collecting E2E evidence (script exit: ${exit_code}, unit exit: ${UNIT_EXIT}, e2e exit: ${E2E_EXIT}, skip unit tests: ${SKIP_UNIT_TESTS})..."

  # Stop screen recording cleanly so the MP4 moov atom is finalized before pull.
  if [[ -n "$SCREENRECORD_PID" ]]; then
    adb shell pkill -INT screenrecord 2>/dev/null || true
    sleep 2
    wait "$SCREENRECORD_PID" 2>/dev/null || true
    SCREENRECORD_PID=""
  fi

  mkdir -p "$SNAPSHOT_DIR" "$EMULATOR_DIR" "$UNIT_REPORT_DIR" "$CONNECTED_REPORT_DIR"

  # Only query adb if a device/emulator is actually online (avoid hanging on early failures).
  if timeout 5 adb get-state >/dev/null 2>&1; then
    # Pull test-generated emulator screenshots. Prefer the uninstall-proof directory
    # under /data/local/tmp because AGP removes /sdcard/Android/data/<app> when it
    # uninstalls the APK at the end of connectedDebugAndroidTest.
    if timeout 10 adb shell test -d "$DEVICE_PERSISTENT_SCREENSHOT_DIR" 2>/dev/null; then
      echo "Pulling emulator screenshots from ${DEVICE_PERSISTENT_SCREENSHOT_DIR}..."
      timeout 30 adb pull "$DEVICE_PERSISTENT_SCREENSHOT_DIR/." "$EMULATOR_DIR/" || echo "Warning: failed to pull ${DEVICE_PERSISTENT_SCREENSHOT_DIR}." >&2
    else
      echo "No emulator screenshot directory found at ${DEVICE_PERSISTENT_SCREENSHOT_DIR}."
    fi
    if timeout 10 adb shell test -d "$DEVICE_SCREENSHOT_DIR" 2>/dev/null; then
      echo "Pulling emulator screenshots from ${DEVICE_SCREENSHOT_DIR}..."
      timeout 30 adb pull "$DEVICE_SCREENSHOT_DIR/." "$EMULATOR_DIR/" || echo "Warning: failed to pull ${DEVICE_SCREENSHOT_DIR}." >&2
    else
      echo "No emulator screenshot directory found at ${DEVICE_SCREENSHOT_DIR}."
    fi

    # Capture whatever is on screen at the end of the run.
    timeout 15 adb exec-out screencap -p > "$EMULATOR_DIR/final-screen.png" 2>/dev/null || true
    if [[ ! -s "$EMULATOR_DIR/final-screen.png" ]]; then
      rm -f "$EMULATOR_DIR/final-screen.png"
    fi

    # Pull screen recording only if the device produced a non-empty file.
    if timeout 10 adb shell test -s "$DEVICE_VIDEO_PATH" 2>/dev/null; then
      timeout 30 adb pull "$DEVICE_VIDEO_PATH" "$EMULATOR_DIR/e2e-run.mp4" || echo "Warning: failed to pull ${DEVICE_VIDEO_PATH}." >&2
    fi
    if [[ -f "$EMULATOR_DIR/e2e-run.mp4" && ! -s "$EMULATOR_DIR/e2e-run.mp4" ]]; then
      rm -f "$EMULATOR_DIR/e2e-run.mp4"
    fi

    # Save the tail of logcat for post-mortem debugging.
    timeout 15 adb logcat -d -t 500 > "$EMULATOR_DIR/logcat.txt" 2>/dev/null || true

    # Capture fallback :tunnel memory snapshot right before stopping a local emulator.
    timeout 15 adb shell dumpsys meminfo "${APP_ID}:tunnel" > "$EMULATOR_DIR/tunnel-meminfo.txt" 2>/dev/null || true
  else
    echo "No online adb device during evidence collection; skipping adb pulls."
  fi

  # Stop the parallel emulator cleanly only after all device artifacts were pulled.
  if [[ -n "$EMULATOR_PID" ]]; then
    local stop_attempt
    echo "Stopping emulator (PID ${EMULATOR_PID}) after pulling all artifacts..."
    kill "$EMULATOR_PID" 2>/dev/null || true
    for ((stop_attempt = 1; stop_attempt <= 20; stop_attempt++)); do
      if ! kill -0 "$EMULATOR_PID" 2>/dev/null; then
        break
      fi
      sleep 0.5
    done
    if kill -0 "$EMULATOR_PID" 2>/dev/null; then
      echo "Emulator did not exit after SIGTERM; sending SIGKILL." >&2
      kill -9 "$EMULATOR_PID" 2>/dev/null || true
    fi
    wait "$EMULATOR_PID" 2>/dev/null || true
    EMULATOR_PID=""
  fi

  # Copy JUnit XML results produced by Gradle.
  local android_build_dir="$PWD/android/app/build"
  copy_xml_results "$UNIT_REPORT_DIR" \
    "$android_build_dir/test-results/testDebugUnitTest"
  copy_xml_results "$CONNECTED_REPORT_DIR" \
    "$android_build_dir/outputs/androidTest-results/connected/debug" \
    "$android_build_dir/outputs/androidTest-results/connected"

  # Layer 2 must produce at least 3 test-generated screenshots and valid perf metrics for a PASS verdict.
  local evidence_ok=true
  if [[ "$E2E_EXIT" -eq 0 && ( "$SKIP_UNIT_TESTS" == "1" || "$UNIT_EXIT" -eq 0 ) ]]; then
    local test_screenshot_count
    test_screenshot_count="$(find "$EMULATOR_DIR" -maxdepth 1 -type f \( -iname '*.png' -o -iname '*.jpg' \) ! -name 'final-screen.png' | wc -l | tr -d ' ')"
    if [[ "${test_screenshot_count:-0}" -lt 3 ]]; then
      echo "::error::Layer 2 completed with only ${test_screenshot_count:-0} test-generated screenshot(s) in ${EMULATOR_DIR}/ (expected at least 3 from AppSmokeE2ETest and DeviceControlE2ETest)." >&2
      evidence_ok=false
    fi
    local perf_metrics_file="$EMULATOR_DIR/perf-metrics.json"
    if [[ ! -s "$perf_metrics_file" ]]; then
      echo "::error::Layer 2 completed without emulator/perf-metrics.json (expected non-empty JSON benchmark metrics from DeviceControlPerfBenchmarkTest)." >&2
      evidence_ok=false
    elif ! python3 -c 'import json, sys; json.load(open(sys.argv[1], encoding="utf-8"))' "$perf_metrics_file" >/dev/null 2>&1; then
      echo "::error::$EMULATOR_DIR/perf-metrics.json is not valid JSON." >&2
      evidence_ok=false
    fi
  fi

  local verdict="FAIL"
  if [[ "$exit_code" -eq 0 && "$E2E_EXIT" -eq 0 && "$evidence_ok" == "true" && ( "$SKIP_UNIT_TESTS" == "1" || "$UNIT_EXIT" -eq 0 ) ]]; then
    verdict="PASS"
  fi

  local report_ok=true
  if ! python3 - "$ARTIFACTS_DIR" "$verdict" "$exit_code" "$UNIT_EXIT" "$E2E_EXIT" \
      "$DEVICE_MODEL" "$DEVICE_RELEASE" "$DEVICE_API" "$DEVICE_ABI" "$DEVICE_WM_SIZE" "$SKIP_UNIT_TESTS" "$PARALLEL_EMULATOR" <<'PY'
import json
import math
import os
import re
import sys
import urllib.parse
import xml.etree.ElementTree as ET
from pathlib import Path

artifacts = Path(sys.argv[1])
verdict = sys.argv[2]
script_exit = sys.argv[3]
unit_exit = sys.argv[4]
e2e_exit = sys.argv[5]
device_model, device_release, device_api, device_abi, device_wm_size = sys.argv[6:11]
skip_unit_tests = sys.argv[11] == "1"
parallel_emulator = sys.argv[12] == "1"

EXPECTED_SNAPSHOTS = [
    "01-onboarding.png",
    "02-dashboard-connected.png",
    "03-dashboard-standby.png",
    "04-settings-sheet.png",
    "05-dashboard-device-control-armed.png",
    "06-device-control-onboarding.png",
    "07-device-control-security-audit.png",
    "08-device-control-security-controls.png",
    "09-dashboard-device-control-disarmed-on-demand.png",
]


def local_name(tag):
    return tag.rsplit("}", 1)[-1]


def collect_junit(directory):
    data = {
        "files": 0,
        "tests": 0,
        "failures": 0,
        "errors": 0,
        "skipped": 0,
        "failed_cases": [],
        "parse_errors": [],
    }
    if not directory.is_dir():
        return data
    for xml_file in sorted(directory.glob("*.xml")):
        data["files"] += 1
        try:
            root = ET.parse(xml_file).getroot()
        except (ET.ParseError, OSError) as exc:
            data["parse_errors"].append(f"{xml_file.name}: {exc}")
            continue
        for suite in root.iter():
            if local_name(suite.tag) != "testsuite":
                continue
            for key in ("tests", "failures", "errors", "skipped"):
                try:
                    data[key] += int(suite.attrib.get(key, "0") or "0")
                except ValueError:
                    pass
        for case in root.iter():
            if local_name(case.tag) != "testcase":
                continue
            if any(local_name(child.tag) in ("failure", "error") for child in list(case)):
                classname = case.attrib.get("classname", "")
                name = case.attrib.get("name", "")
                data["failed_cases"].append(f"{classname}.{name}" if classname else name)
    return data


unit = collect_junit(artifacts / "reports" / "unit")
connected = collect_junit(artifacts / "reports" / "connected")

snapshot_dir = artifacts / "local-s23-snapshots"
emulator_dir = artifacts / "emulator"
local_pngs = sorted(snapshot_dir.glob("*.png")) if snapshot_dir.is_dir() else []
emulator_images = (
    sorted(p for p in emulator_dir.iterdir() if p.is_file() and p.suffix.lower() in ('.png', '.jpg'))
    if emulator_dir.is_dir()
    else []
)


def md_escape(text):
    return text.replace("[", "\\[").replace("]", "\\]")


def md_image(path):
    rel = path.relative_to(artifacts).as_posix()
    url = urllib.parse.quote(rel, safe="/")
    return f"![{md_escape(path.stem)}]({url})"


layer1_summary = (
    "- **Layer 1 (`testDebugUnitTest` + S23 snapshots):** skipped (SKIP_UNIT_TESTS=1; executed in Build Android APK)"
    if skip_unit_tests
    else f"- **Layer 1 (`testDebugUnitTest` + S23 snapshots) exit code:** {unit_exit}"
)
layer2_runner = "am instrument" if parallel_emulator else "connectedDebugAndroidTest"

lines = [
    "# Android E2E Visual Report",
    "",
    f"- **Verdict:** {verdict}",
    layer1_summary,
    f"- **Layer 2 (`{layer2_runner}`) exit code:** {e2e_exit}",
    f"- **Script exit code:** {script_exit}",
    (
        "- **Emulator:** "
        f"model `{device_model}`, Android release `{device_release}`, API level `{device_api}`, "
        f"ABI `{device_abi}`, screen `{device_wm_size}`"
    ),
    "",
    "## Test Results",
    "",
    "| Suite | Tests | Failures | Errors | Skipped | JUnit XML files |",
    "| --- | ---: | ---: | ---: | ---: | ---: |",
]
for label, data in (
    ("Unit (`testDebugUnitTest`)", unit),
    (f"Instrumented E2E (`{layer2_runner}`)", connected),
):
    if skip_unit_tests and label.startswith("Unit"):
        lines.append(f"| {label} | skipped | skipped | skipped | skipped | 0 |")
    elif data["files"] > 0:
        lines.append(
            f"| {label} | {data['tests']} | {data['failures']} | {data['errors']} | "
            f"{data['skipped']} | {data['files']} |"
        )
    else:
        lines.append(f"| {label} | unavailable | unavailable | unavailable | unavailable | 0 |")
lines.append("")

test_notes = []
for label, data in (("Unit", unit), ("Instrumented E2E", connected)):
    if skip_unit_tests and label == "Unit":
        continue
    if data["files"] == 0:
        test_notes.append(f"- {label}: no JUnit XML reports found (counts unavailable).")
    for err in data["parse_errors"]:
        test_notes.append(f"- {label}: failed to parse {err}")
    for case in data["failed_cases"]:
        test_notes.append(f"- {label} failed test: `{case}`")
if test_notes:
    lines.extend(test_notes)
    lines.append("")

lines.append("## Local S23 Snapshots")
lines.append("")
local_names = {p.name for p in local_pngs}
missing_local = [name for name in EXPECTED_SNAPSHOTS if name not in local_names]
if skip_unit_tests:
    lines.append("skipped (SKIP_UNIT_TESTS=1; executed in Build Android APK — see `android-layer1-snapshots` artifact and `android-layer1-s23` PR report).")
    lines.append("")
elif missing_local:
    lines.append("Missing expected snapshots: " + ", ".join(f"`{name}`" for name in missing_local))
    lines.append("")
if local_pngs:
    for png in local_pngs:
        lines.append(md_image(png))
        lines.append("")
elif not skip_unit_tests:
    lines.append("_No local S23 snapshots were generated._")
    lines.append("")

lines.append("## Emulator Screenshots")
lines.append("")
if emulator_images:
    for image in emulator_images:
        lines.append(md_image(image))
        lines.append("")
else:
    lines.append("_No emulator screenshots were captured._")
    lines.append("")

logcat = emulator_dir / "logcat.txt"
if logcat.is_file() and logcat.stat().st_size > 0:
    lines.append("- Logcat tail: [emulator/logcat.txt](emulator/logcat.txt)")
    lines.append("")

lines.append("## Screen Recording")
lines.append("")
video = emulator_dir / "e2e-run.mp4"
if video.is_file() and video.stat().st_size > 0:
    video_url = urllib.parse.quote(video.relative_to(artifacts).as_posix(), safe="/")
    video_kib = video.stat().st_size / 1024
    lines.append(f"- Screen recording captured: [emulator/e2e-run.mp4]({video_url}) ({video_kib:.1f} KiB)")
else:
    lines.append("_No screen recording (`emulator/e2e-run.mp4`) was captured._")
lines.append("")


def to_number(value):
    if isinstance(value, bool) or value is None:
        return None
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    return number if math.isfinite(number) else None


def fmt_num(value, digits=2):
    number = to_number(value)
    return f"{number:.{digits}f}" if number is not None else "n/a"


def fmt_int(value):
    number = to_number(value)
    return f"{int(round(number))}" if number is not None else "n/a"


def fmt_pct(value):
    number = to_number(value)
    return f"{number:.2f}%" if number is not None else "n/a"


def pct_reduction(raw_value, reduced_value):
    raw_number = to_number(raw_value)
    reduced_number = to_number(reduced_value)
    if raw_number is None or reduced_number is None or raw_number <= 0:
        return None
    return (1.0 - (reduced_number / raw_number)) * 100.0


lines.append("## Performance Metrics (Android 17 Emulator)")
lines.append("")
perf_path = emulator_dir / "perf-metrics.json"
perf_data = None
perf_parse_error = None
if perf_path.is_file():
    try:
        parsed = json.loads(perf_path.read_text(encoding="utf-8"))
        if isinstance(parsed, dict):
            perf_data = parsed
        else:
            perf_parse_error = "top-level JSON value is not an object"
    except (OSError, ValueError) as exc:
        perf_parse_error = str(exc)

if perf_data is not None:
    context_bits = []
    for key, label in (("schema_version", "schema v"), ("api_level", "API"), ("iterations", "iterations")):
        if perf_data.get(key) is not None:
            context_bits.append(f"{label} {perf_data.get(key)}")
    if context_bits:
        lines.append(f"- Source: `emulator/perf-metrics.json` ({', '.join(context_bits)})")
        lines.append("")

    metrics = perf_data.get("metrics")
    if not isinstance(metrics, dict):
        metrics = {}
    op_order = [
        "status_hot_path",
        "ui_tree_live_capture",
        "batch_multi_step",
        "prefs_cached_read",
        "audit_async_append",
    ]
    lines.append("### Operation Latency")
    lines.append("")
    lines.append("| Operation | p50 (ms) | p95 (ms) | max (ms) | mean (ms) |")
    lines.append("| --- | ---: | ---: | ---: | ---: |")
    for op in op_order + sorted(k for k in metrics if k not in op_order):
        entry = metrics.get(op)
        if not isinstance(entry, dict):
            entry = {}
        lines.append(
            f"| `{op}` | {fmt_num(entry.get('p50_ms'))} | {fmt_num(entry.get('p95_ms'))} | "
            f"{fmt_num(entry.get('max_ms'))} | {fmt_num(entry.get('mean_ms'))} |"
        )
    lines.append("")

    payload = perf_data.get("payload")
    if not isinstance(payload, dict):
        payload = {}
    raw_bytes = payload.get("raw_json_bytes")
    compact_bytes = payload.get("compact_json_bytes")
    gzip_bytes = payload.get("gzip_bytes")
    compact_gzip_bytes = payload.get("compact_gzip_bytes")
    compact_reduction = payload.get("compact_reduction_pct")
    if compact_reduction is None:
        compact_reduction = pct_reduction(raw_bytes, compact_bytes)
    gzip_reduction = payload.get("gzip_reduction_pct")
    if gzip_reduction is None:
        gzip_reduction = pct_reduction(raw_bytes, gzip_bytes)

    lines.append("### Payload")
    lines.append("")
    lines.append("| Metric | Value |")
    lines.append("| --- | ---: |")
    lines.append(f"| `node_count` | {fmt_int(payload.get('node_count'))} |")
    lines.append(f"| `raw_json_bytes` | {fmt_int(raw_bytes)} |")
    lines.append(f"| `compact_json_bytes` | {fmt_int(compact_bytes)} |")
    lines.append(f"| `gzip_bytes` | {fmt_int(gzip_bytes)} |")
    lines.append(f"| `compact_gzip_bytes` | {fmt_int(compact_gzip_bytes)} |")
    lines.append(f"| `compact_reduction_pct` | {fmt_pct(compact_reduction)} |")
    lines.append(f"| `gzip_reduction_pct` | {fmt_pct(gzip_reduction)} |")
    lines.append("")

    memory = perf_data.get("memory")
    if not isinstance(memory, dict):
        memory = {}
    fallback_tunnel_kib = None
    meminfo_path = emulator_dir / "tunnel-meminfo.txt"
    if meminfo_path.is_file():
        meminfo_text = meminfo_path.read_text(encoding="utf-8", errors="replace")
        match = re.search(r"TOTAL\s+PSS:\s*(\d+)", meminfo_text)
        if not match:
            match = re.search(r"^\s*TOTAL\s+(\d+)\b", meminfo_text, re.MULTILINE)
        if match:
            fallback_tunnel_kib = int(match.group(1))
    tunnel_kib = to_number(memory.get("tunnel_pss_kib"))
    tunnel_mib = to_number(memory.get("tunnel_pss_mib"))
    if tunnel_kib is None and fallback_tunnel_kib is not None:
        tunnel_kib = float(fallback_tunnel_kib)
    if tunnel_mib is None and tunnel_kib is not None:
        tunnel_mib = tunnel_kib / 1024.0
    if tunnel_kib is None and tunnel_mib is not None:
        tunnel_kib = tunnel_mib * 1024.0
    main_kib = to_number(memory.get("main_pss_kib"))
    main_mib = to_number(memory.get("main_pss_mib"))
    if main_mib is None and main_kib is not None:
        main_mib = main_kib / 1024.0
    if main_kib is None and main_mib is not None:
        main_kib = main_mib * 1024.0

    lines.append("### Memory")
    lines.append("")
    lines.append("| Process | PSS (MiB) | PSS (KiB) |")
    lines.append("| --- | ---: | ---: |")
    lines.append(f"| `:tunnel` | {fmt_num(tunnel_mib)} | {fmt_int(tunnel_kib)} |")
    lines.append(f"| main process | {fmt_num(main_mib)} | {fmt_int(main_kib)} |")
    lines.append("")
elif perf_parse_error:
    lines.append(f"_Failed to parse `emulator/perf-metrics.json`: {perf_parse_error}_")
    lines.append("")
else:
    lines.append("_No `emulator/perf-metrics.json` was captured._")
    lines.append("")

lines.append("## CI Run")
lines.append("")
server = os.environ.get("GITHUB_SERVER_URL", "").strip()
repo = os.environ.get("GITHUB_REPOSITORY", "").strip()
run_id = os.environ.get("GITHUB_RUN_ID", "").strip()
if server and repo and run_id:
    run_url = f"{server}/{repo}/actions/runs/{run_id}"
    lines.append(f"- GitHub Actions run: [{run_url}]({run_url})")
    lines.append("- Evidence artifact: `android-e2e-evidence` (download from the workflow run page)")
else:
    lines.append("_Not running in GitHub Actions CI._")
lines.append("")

report_path = artifacts / "visual-report.md"
report_path.write_text("\n".join(lines).rstrip("\n") + "\n", encoding="utf-8")
PY
  then
    echo "::error::Failed to generate ${REPORT_MD}." >&2
    report_ok=false
  fi

  echo "Visual report: ${REPORT_MD} (verdict: ${verdict})"

  local final_exit=0
  if [[ "$exit_code" -ne 0 ]]; then
    final_exit="$exit_code"
  elif [[ "$UNIT_EXIT" -ne 0 ]]; then
    final_exit="$UNIT_EXIT"
  elif [[ "$E2E_EXIT" -ne 0 ]]; then
    final_exit="$E2E_EXIT"
  elif [[ "$evidence_ok" != "true" || "$report_ok" != "true" ]]; then
    final_exit=1
  fi

  echo "E2E finished with exit code ${final_exit} (verdict: ${verdict})."
  exit "$final_exit"
}

enable_accessibility_for_layer2() {
  accessibility_setup_ok=true
  if ! adb shell settings put secure enabled_accessibility_services "$ACCESSIBILITY_SERVICE_COMPONENT"; then
    echo "::error::Failed to set enabled_accessibility_services to ${ACCESSIBILITY_SERVICE_COMPONENT}." >&2
    accessibility_setup_ok=false
  fi
  if ! adb shell settings put secure accessibility_enabled 1; then
    echo "::error::Failed to set accessibility_enabled to 1." >&2
    accessibility_setup_ok=false
  fi
  enabled_accessibility_services="$(adb shell settings get secure enabled_accessibility_services 2>/dev/null | tr -d '\r\n' || true)"
  accessibility_enabled="$(adb shell settings get secure accessibility_enabled 2>/dev/null | tr -d '\r\n' || true)"
  echo "enabled_accessibility_services: ${enabled_accessibility_services:-<unset>}"
  echo "accessibility_enabled: ${accessibility_enabled:-<unset>}"

  accessibility_bound=false
  accessibility_dump=""
  local attempt
  for ((attempt = 1; attempt <= 20; attempt++)); do
    if ! accessibility_dump="$(adb shell dumpsys accessibility | tr -d '\r')"; then
      echo "::error::adb shell dumpsys accessibility failed while waiting for ${ACCESSIBILITY_SERVICE_COMPONENT} to bind (attempt ${attempt}/20)." >&2
      accessibility_setup_ok=false
      accessibility_dump=""
      break
    fi
    if awk '
      function is_match(s) { return s ~ /Controle Remoto Colab Tunnel|DeviceControlAccessibilityService/ }
      /Bound services/ {
        in_bound = 1
        if (is_match($0)) found = 1
        next
      }
      in_bound {
        trimmed = $0
        sub(/^[[:space:]]+/, "", trimmed)
        if (trimmed == "}" ||
            trimmed ~ /^(Enabled|Binding|Crashed) services/ ||
            trimmed ~ /^(Client list info|User state)/) {
          in_bound = 0
        } else if (is_match($0)) {
          found = 1
        }
      }
      END { exit(found ? 0 : 1) }
    ' <<<"$accessibility_dump"; then
      accessibility_bound=true
      break
    fi
    if [[ "$attempt" -lt 20 ]]; then
      sleep 0.5
    fi
  done

  if [[ "$accessibility_bound" == "true" ]]; then
    echo "DeviceControlAccessibilityService bound in dumpsys accessibility after ${attempt} attempt(s)."
  else
    echo "::warning::DeviceControlAccessibilityService was not observed as bound in dumpsys accessibility within 10s." >&2
  fi
  echo "dumpsys accessibility excerpts (Bound / Enabled / Crashed services):"
  awk '
    /Bound services|Enabled services|Crashed services|Controle Remoto Colab Tunnel|DeviceControlAccessibilityService|Service\[/ {
      if (count < 60) {
        print
        count++
      }
    }
  ' <<<"$accessibility_dump"
}

parse_instrumentation_results() {
  local log_file="$1"
  local xml_file="$2"
  python3 - "$log_file" "$xml_file" <<'PY'
import sys
from pathlib import Path
from xml.sax.saxutils import escape, quoteattr

log_path = Path(sys.argv[1])
xml_path = Path(sys.argv[2])
log_text = log_path.read_text(encoding="utf-8", errors="replace") if log_path.is_file() else ""
lines = log_text.splitlines()

current = {"class": "", "test": "", "stack": "", "time": "", "multi": None}
results = []
instrumentation_code = None
failures_banner = False

for raw_line in lines:
    line = raw_line.rstrip("\r\n")
    if "FAILURES!!!" in line:
        failures_banner = True

    if line.startswith("INSTRUMENTATION_STATUS: "):
        body = line[len("INSTRUMENTATION_STATUS: "):]
        if "=" in body:
            key, value = body.split("=", 1)
        else:
            key, value = body, ""
        if key == "class":
            current["class"] = value.strip()
            current["multi"] = None
        elif key == "test":
            current["test"] = value.strip()
            current["multi"] = None
        elif key == "stack":
            current["stack"] = value
            current["multi"] = "stack"
        elif key in ("time", "duration"):
            current["time"] = value.strip()
            current["multi"] = None
        else:
            current["multi"] = "ignore"
        continue

    if line.startswith("INSTRUMENTATION_STATUS_CODE:"):
        raw_code = line.split(":", 1)[1].strip()
        try:
            code = int(raw_code)
        except ValueError:
            code = None
        current["multi"] = None
        if code == 1:
            # Start event: keep class/test and clear any stale result fields.
            current["stack"] = ""
            current["time"] = ""
        else:
            test_class = current["class"].strip()
            test_name = current["test"].strip()
            if test_class or test_name:
                results.append(
                    {
                        "class": test_class,
                        "test": test_name,
                        "code": code if code is not None else -1,
                        "raw_code": raw_code,
                        "stack": current["stack"].strip("\n"),
                        "time": current["time"].strip(),
                    }
                )
            current["stack"] = ""
            current["time"] = ""
            current["class"] = ""
            current["test"] = ""
        continue

    if line.startswith("INSTRUMENTATION_RESULT: "):
        body = line[len("INSTRUMENTATION_RESULT: "):]
        current["multi"] = "ignore" if body.startswith("stream=") else None
        continue

    if line.startswith("INSTRUMENTATION_CODE:"):
        raw_code = line.split(":", 1)[1].strip()
        try:
            instrumentation_code = int(raw_code)
        except ValueError:
            instrumentation_code = None
        current["multi"] = None
        continue

    if current["multi"] == "stack":
        current["stack"] += ("\n" if current["stack"] else "") + line

tests = len(results)
failures = [r for r in results if r["code"] == -2]
skipped = [r for r in results if r["code"] == -3]
errors = [r for r in results if r["code"] not in (0, -2, -3)]

fail_reasons = []
if tests == 0:
    fail_reasons.append("tests == 0")
if failures:
    fail_reasons.append(f"failures == {len(failures)}")
if errors:
    fail_reasons.append(f"errors == {len(errors)}")
if skipped:
    fail_reasons.append(f"skipped == {len(skipped)}")
if instrumentation_code != -1:
    fail_reasons.append(f"INSTRUMENTATION_CODE is {instrumentation_code!r}, expected -1")
if failures_banner:
    fail_reasons.append("FAILURES!!! appeared in instrumentation log")


def fmt_time(raw):
    try:
        return f"{float(raw):.3f}"
    except (TypeError, ValueError):
        return "0.000"


xml_lines = [
    '<?xml version="1.0" encoding="UTF-8"?>',
    f'<testsuites tests="{tests}" failures="{len(failures)}" errors="{len(errors)}" skipped="{len(skipped)}">',
    (
        f'  <testsuite name="dev.lgwacker.colabtunnel.emulator-e2e" tests="{tests}" '
        f'failures="{len(failures)}" errors="{len(errors)}" skipped="{len(skipped)}" time="0.000">'
    ),
]
for result in results:
    test_class = result["class"] or "unknown"
    test_name = result["test"] or "unknown"
    attrs = (
        f"classname={quoteattr(test_class)} name={quoteattr(test_name)} "
        f'time="{fmt_time(result["time"])}"'
    )
    if result["code"] == 0:
        xml_lines.append(f"    <testcase {attrs} />")
    elif result["code"] == -3:
        xml_lines.extend(
            [
                f"    <testcase {attrs}>",
                "      <skipped />",
                "    </testcase>",
            ]
        )
    elif result["code"] == -2:
        stack = result["stack"]
        message = stack.splitlines()[0] if stack else "Test failed"
        xml_lines.extend(
            [
                f"    <testcase {attrs}>",
                f'      <failure message={quoteattr(message)} type="AssertionError">{escape(stack)}</failure>',
                "    </testcase>",
            ]
        )
    else:
        stack = result["stack"]
        message = stack.splitlines()[0] if stack else f"Test error (raw status {result['raw_code']})"
        xml_lines.extend(
            [
                f"    <testcase {attrs}>",
                f'      <error message={quoteattr(message)} type="InstrumentationError">{escape(stack)}</error>',
                "    </testcase>",
            ]
        )
xml_lines.extend(["  </testsuite>", "</testsuites>"])
xml_path.parent.mkdir(parents=True, exist_ok=True)
xml_path.write_text("\n".join(xml_lines) + "\n", encoding="utf-8")

print(
    f"Instrumentation summary: tests={tests}, failures={len(failures)}, errors={len(errors)}, "
    f"skipped={len(skipped)}, INSTRUMENTATION_CODE={instrumentation_code}"
)
if fail_reasons:
    print("Instrumentation FAIL-CLOSED checks triggered: " + "; ".join(fail_reasons), file=sys.stderr)
    for result in results:
        if result["code"] != 0:
            stack_preview = "\n".join(result["stack"].splitlines()[:8])
            print(
                f" - {result['class']}.{result['test']} (status={result['raw_code']})\n{stack_preview}",
                file=sys.stderr,
            )
    sys.exit(1)
PY
}

run_parallel_emulator_e2e() {
  local android_sdk=""
  if [[ -n "${ANDROID_HOME:-}" ]]; then
    android_sdk="$ANDROID_HOME"
  elif [[ -n "${ANDROID_SDK_ROOT:-}" ]]; then
    android_sdk="$ANDROID_SDK_ROOT"
  elif [[ -d "/usr/local/lib/android/sdk" ]]; then
    android_sdk="/usr/local/lib/android/sdk"
  fi
  if [[ -z "$android_sdk" || ! -d "$android_sdk" ]]; then
    echo "::error::Android SDK not found (ANDROID_HOME/ANDROID_SDK_ROOT unset and /usr/local/lib/android/sdk missing)." >&2
    E2E_EXIT=1
    exit 1
  fi
  export ANDROID_HOME="$android_sdk"
  export ANDROID_SDK_ROOT="$android_sdk"
  local ndk_version="${ANDROID_NDK_VERSION:-28.2.13676358}"
  export ANDROID_NDK_HOME="${ANDROID_NDK_HOME:-${android_sdk}/ndk/${ndk_version}}"
  export ANDROID_NDK_ROOT="${ANDROID_NDK_ROOT:-${ANDROID_NDK_HOME}}"
  export PATH="${android_sdk}/platform-tools:${android_sdk}/emulator:${android_sdk}/cmdline-tools/latest/bin:${PATH}"

  local emulator_bin="${android_sdk}/emulator/emulator"
  if [[ ! -x "$emulator_bin" ]]; then
    echo "::error::Android emulator binary not found at ${emulator_bin}." >&2
    E2E_EXIT=1
    exit 1
  fi

  local avdmanager_bin=""
  local candidate
  for candidate in \
    "${android_sdk}/cmdline-tools/latest/bin/avdmanager" \
    "${android_sdk}/cmdline-tools/bin/avdmanager" \
    "${android_sdk}/tools/bin/avdmanager"; do
    if [[ -x "$candidate" ]]; then
      avdmanager_bin="$candidate"
      break
    fi
  done
  if [[ -z "$avdmanager_bin" ]]; then
    avdmanager_bin="$(command -v avdmanager || true)"
  fi
  if [[ -z "$avdmanager_bin" || ! -x "$avdmanager_bin" ]]; then
    echo "::error::avdmanager not found under ${android_sdk}." >&2
    E2E_EXIT=1
    exit 1
  fi

  local avd_name="colab_e2e"
  local system_image_package="system-images;android-37.0;google_apis;x86_64"
  export ANDROID_AVD_HOME="${ANDROID_AVD_HOME:-${HOME}/.android/avd}"
  mkdir -p "$ANDROID_AVD_HOME"

  echo "Creating AVD ${avd_name} in ${ANDROID_AVD_HOME} with ${system_image_package}..."
  "$avdmanager_bin" delete avd -n "$avd_name" >/dev/null 2>&1 || true
  if ! echo "no" | "$avdmanager_bin" create avd \
      -n "$avd_name" \
      --package "$system_image_package" \
      --device pixel_6 \
      --force; then
    echo "::warning::AVD creation with --device pixel_6 failed; retrying without --device pixel_6." >&2
    echo "no" | "$avdmanager_bin" create avd \
      -n "$avd_name" \
      --package "$system_image_package" \
      --force
  fi

  local avd_config="${ANDROID_AVD_HOME}/${avd_name}.avd/config.ini"
  if [[ ! -f "$avd_config" ]]; then
    avd_config="$(find "${HOME}/.android" "${HOME}/.config/.android" "${ANDROID_AVD_HOME}" -path "*/${avd_name}.avd/config.ini" -type f 2>/dev/null | head -n 1 || true)"
  fi
  if [[ -z "$avd_config" || ! -f "$avd_config" ]]; then
    echo "::error::AVD config not found for ${avd_name} under ${ANDROID_AVD_HOME} or ~/.config/.android." >&2
    E2E_EXIT=1
    exit 1
  fi

  local entry key value
  for entry in \
    "hw.cpu.ncore=3" \
    "hw.ramSize=2560" \
    "disk.dataPartition.size=4096M" \
    "hw.gpu.enabled=yes" \
    "hw.gpu.mode=swiftshader_indirect"; do
    key="${entry%%=*}"
    value="${entry#*=}"
    if grep -q "^${key}=" "$avd_config"; then
      sed -i "s|^${key}=.*|${key}=${value}|" "$avd_config"
    else
      printf '%s=%s\n' "$key" "$value" >> "$avd_config"
    fi
  done

  echo "Starting 3-core nice-prioritized parallel emulator (${avd_name}) in background..."
  nice -n 15 "$emulator_bin" -avd "$avd_name" \
    -no-window -no-boot-anim -no-audio -no-snapshot-save -no-metrics \
    -gpu swiftshader_indirect -camera-back none \
    -cores 3 -memory 2560 -wipe-data \
    > "$EMULATOR_DIR/emulator.log" 2>&1 &
  EMULATOR_PID=$!
  echo "Emulator PID: ${EMULATOR_PID}; log: ${EMULATOR_DIR}/emulator.log"

  echo "Building debug + androidTest APKs concurrently while the emulator boots: gradle -p android assembleDebug assembleDebugAndroidTest"
  local build_exit=0
  if gradle -p android assembleDebug assembleDebugAndroidTest; then
    echo "Single Gradle build (assembleDebug assembleDebugAndroidTest) succeeded."
  else
    build_exit=$?
    E2E_EXIT="$build_exit"
    echo "::error::Parallel Gradle build (assembleDebug assembleDebugAndroidTest) failed with exit code ${build_exit}." >&2
    exit "$build_exit"
  fi

  echo "Waiting up to 180s for emulator (PID ${EMULATOR_PID}) to boot..."
  local boot_completed=""
  local deadline=$((SECONDS + 180))
  while (( SECONDS < deadline )); do
    if ! kill -0 "$EMULATOR_PID" 2>/dev/null; then
      echo "::error::Emulator process ${EMULATOR_PID} exited before completing boot. Tail of emulator.log:" >&2
      tail -n 80 "$EMULATOR_DIR/emulator.log" >&2 || true
      E2E_EXIT=1
      exit 1
    fi
    if adb get-state >/dev/null 2>&1; then
      boot_completed="$(adb shell getprop sys.boot_completed 2>/dev/null | tr -d '\r\n' || true)"
      if [[ "$boot_completed" == "1" ]]; then
        break
      fi
    elif command -v timeout >/dev/null 2>&1; then
      timeout 3 adb wait-for-device >/dev/null 2>&1 || true
    fi
    sleep 1
  done
  if [[ "$boot_completed" != "1" ]]; then
    echo "::error::Emulator did not report sys.boot_completed=1 within 180s. Tail of emulator.log:" >&2
    tail -n 80 "$EMULATOR_DIR/emulator.log" >&2 || true
    E2E_EXIT=1
    exit 1
  fi
  echo "Emulator boot completed (sys.boot_completed=1)."

  local props_output=""
  props_output="$(adb shell 'getprop ro.product.model; getprop ro.build.version.release; getprop ro.build.version.sdk; getprop ro.product.cpu.abi; wm size' 2>/dev/null | tr -d '\r' || true)"
  DEVICE_MODEL="$(printf '%s\n' "$props_output" | sed -n '1p')"
  DEVICE_RELEASE="$(printf '%s\n' "$props_output" | sed -n '2p')"
  DEVICE_API="$(printf '%s\n' "$props_output" | sed -n '3p')"
  DEVICE_ABI="$(printf '%s\n' "$props_output" | sed -n '4p')"
  DEVICE_WM_SIZE="$(printf '%s\n' "$props_output" | sed -n '5p')"
  DEVICE_MODEL="${DEVICE_MODEL:-unavailable}"
  DEVICE_RELEASE="${DEVICE_RELEASE:-unavailable}"
  DEVICE_API="${DEVICE_API:-unavailable}"
  DEVICE_ABI="${DEVICE_ABI:-unavailable}"
  DEVICE_WM_SIZE="${DEVICE_WM_SIZE:-unavailable}"

  echo "Device model: ${DEVICE_MODEL}"
  echo "Device Android release (ro.build.version.release): ${DEVICE_RELEASE}"
  echo "Device API level (ro.build.version.sdk): ${DEVICE_API}"
  echo "Device ABI: ${DEVICE_ABI}"
  echo "Device screen size: ${DEVICE_WM_SIZE}"

  if ! adb shell "set -e; \
      settings put global window_animation_scale 0; \
      settings put global transition_animation_scale 0; \
      settings put global animator_duration_scale 0; \
      settings put global hide_error_dialogs 1; \
      settings put secure anr_show_background 0; \
      (rm -rf ${DEVICE_VIDEO_PATH} ${DEVICE_SCREENSHOT_DIR} ${DEVICE_PERSISTENT_SCREENSHOT_DIR} || true); \
      am broadcast -a android.intent.action.CLOSE_SYSTEM_DIALOGS >/dev/null 2>&1 || true; \
      input keyevent 82 || true"; then
    echo "::error::Failed to batch emulator setup (animations/settings/cleanup/unlock)." >&2
    E2E_EXIT=1
    exit 1
  fi

  local debug_apk=""
  local android_test_apk=""
  debug_apk="$(find android/app/build/outputs/apk/debug -maxdepth 1 -type f -name '*.apk' 2>/dev/null | sort | head -n 1 || true)"
  android_test_apk="$(find android/app/build/outputs/apk/androidTest/debug -maxdepth 1 -type f -name '*.apk' 2>/dev/null | sort | head -n 1 || true)"
  if [[ -z "$debug_apk" || -z "$android_test_apk" ]]; then
    echo "::error::Expected prebuilt APKs not found (debug='${debug_apk}', androidTest='${android_test_apk}')." >&2
    E2E_EXIT=1
    exit 1
  fi

  echo "Installing debug APK: ${debug_apk}"
  local install_exit=0
  if adb install -r -t "$debug_apk"; then
    echo "Debug APK installed."
  else
    install_exit=$?
    echo "::error::Failed to install debug APK ${debug_apk} (exit ${install_exit})." >&2
    E2E_EXIT=1
    exit 1
  fi

  echo "Installing androidTest APK: ${android_test_apk}"
  if adb install -r -t "$android_test_apk"; then
    echo "AndroidTest APK installed."
  else
    install_exit=$?
    echo "::error::Failed to install androidTest APK ${android_test_apk} (exit ${install_exit})." >&2
    E2E_EXIT=1
    exit 1
  fi

  enable_accessibility_for_layer2
  if [[ "$accessibility_setup_ok" != "true" && "$E2E_EXIT" -eq 0 ]]; then
    E2E_EXIT=1
  fi

  adb shell screenrecord --size 360x640 --bit-rate 1M --time-limit 90 "$DEVICE_VIDEO_PATH" >/dev/null 2>&1 &
  SCREENRECORD_PID=$!

  mkdir -p "$CONNECTED_REPORT_DIR"
  local instrumentation_log="$EMULATOR_DIR/instrumentation.log"
  local instrument_exit=0
  echo "Running Layer 2 instrumentation: adb shell am instrument -w -r -e debug false ${APP_ID}.test/androidx.test.runner.AndroidJUnitRunner"
  adb shell am instrument -w -r -e debug false "${APP_ID}.test/androidx.test.runner.AndroidJUnitRunner" | tee "$instrumentation_log" || instrument_exit=$?

  local parse_exit=0
  local xml_file="${CONNECTED_REPORT_DIR}/TEST-emulator-e2e.xml"
  parse_instrumentation_results "$instrumentation_log" "$xml_file" || parse_exit=$?

  if [[ "$instrument_exit" -ne 0 || "$parse_exit" -ne 0 ]]; then
    if [[ "$E2E_EXIT" -eq 0 ]]; then
      E2E_EXIT=1
    fi
    echo "::error::Layer 2 parallel E2E failed (instrument exit ${instrument_exit}, parser exit ${parse_exit})." >&2
  else
    echo "Layer 2 parallel E2E passed (${xml_file})."
  fi
}

trap collect_evidence EXIT

# 1. Prepare clean artifact directories.
rm -rf "$SNAPSHOT_DIR" "$EMULATOR_DIR" "$REPORTS_DIR"
rm -f "$REPORT_MD"
mkdir -p "$SNAPSHOT_DIR" "$EMULATOR_DIR" "$REPORTS_DIR"

# 2. Layer 1: unit tests + S23 visual snapshots (unless skipped for Layer 2-only CI).
if [[ "$SKIP_UNIT_TESTS" == "1" ]]; then
  echo "Skipping Layer 1 (SKIP_UNIT_TESTS=1); unit tests and local S23 snapshots run in the Build Android APK job."
else
  echo "Running Layer 1: gradle -p android testDebugUnitTest -DvisualSnapshotDir=${SNAPSHOT_DIR}"
  if gradle -p android testDebugUnitTest -DvisualSnapshotDir="$SNAPSHOT_DIR"; then
    UNIT_EXIT=0
  else
    UNIT_EXIT=$?
    echo "::error::Layer 1 (testDebugUnitTest) failed with exit code ${UNIT_EXIT}." >&2
  fi

  # Verify all expected S23 snapshots exist and are non-empty.
  if [[ "$UNIT_EXIT" -eq 0 ]]; then
    png_count="$(find "$SNAPSHOT_DIR" -maxdepth 1 -type f -name '*.png' | wc -l | tr -d ' ')"
    missing_snapshots=0
    for snapshot in "${EXPECTED_SNAPSHOTS[@]}"; do
      if [[ ! -s "$SNAPSHOT_DIR/$snapshot" ]]; then
        echo "::error::Expected S23 snapshot missing or empty: ${snapshot}" >&2
        missing_snapshots=$((missing_snapshots + 1))
      fi
    done
    if [[ "${png_count:-0}" -lt "${#EXPECTED_SNAPSHOTS[@]}" || "$missing_snapshots" -gt 0 ]]; then
      echo "::error::Layer 1 visual snapshots incomplete: ${png_count:-0} PNG(s) in ${SNAPSHOT_DIR}, ${missing_snapshots} expected snapshot(s) missing or empty (expected at least ${#EXPECTED_SNAPSHOTS[@]})." >&2
      UNIT_EXIT=1
    fi
  fi
fi

# 3. Emulator preparation and Layer 2 (only when Layer 1 passed or was skipped).
if [[ "$SKIP_UNIT_TESTS" == "1" || "$UNIT_EXIT" -eq 0 ]]; then
  if [[ "$PARALLEL_EMULATOR" == "1" ]]; then
    echo "Running Layer 2 in PARALLEL_EMULATOR=1 turbo mode (4-core emulator + single Gradle build + direct am instrument)..."
    run_parallel_emulator_e2e
  else
  echo "Preparing Android emulator for Layer 2..."
  device_ready=true
  if ! adb wait-for-device; then
    echo "::error::adb wait-for-device failed; no emulator available." >&2
    device_ready=false
    E2E_EXIT=1
  fi

  if [[ "$device_ready" == "true" ]]; then
    # Poll sys.boot_completed for up to 60s (API 37 cold boot can take longer).
    boot_completed=""
    for ((attempt = 1; attempt <= 60; attempt++)); do
      boot_completed="$(adb shell getprop sys.boot_completed 2>/dev/null | tr -d '\r\n' || true)"
      if [[ "$boot_completed" == "1" ]]; then
        break
      fi
      sleep 1
    done
    if [[ "$boot_completed" != "1" ]]; then
      echo "::warning::Emulator did not report sys.boot_completed=1 within 60s; continuing to Layer 2." >&2
    fi

    DEVICE_MODEL="$(adb shell getprop ro.product.model 2>/dev/null | tr -d '\r\n' || true)"
    DEVICE_RELEASE="$(adb shell getprop ro.build.version.release 2>/dev/null | tr -d '\r\n' || true)"
    DEVICE_API="$(adb shell getprop ro.build.version.sdk 2>/dev/null | tr -d '\r\n' || true)"
    DEVICE_ABI="$(adb shell getprop ro.product.cpu.abi 2>/dev/null | tr -d '\r\n' || true)"
    DEVICE_WM_SIZE="$(adb shell wm size 2>/dev/null | tr -d '\r\n' || true)"
    DEVICE_MODEL="${DEVICE_MODEL:-unavailable}"
    DEVICE_RELEASE="${DEVICE_RELEASE:-unavailable}"
    DEVICE_API="${DEVICE_API:-unavailable}"
    DEVICE_ABI="${DEVICE_ABI:-unavailable}"
    DEVICE_WM_SIZE="${DEVICE_WM_SIZE:-unavailable}"

    echo "Device model: ${DEVICE_MODEL}"
    echo "Device Android release (ro.build.version.release): ${DEVICE_RELEASE}"
    echo "Device API level (ro.build.version.sdk): ${DEVICE_API}"
    echo "Device ABI: ${DEVICE_ABI}"
    echo "Device screen size: ${DEVICE_WM_SIZE}"

    # Clear stale screenshots/video from previous runs.
    adb shell rm -rf "$DEVICE_VIDEO_PATH" "$DEVICE_SCREENSHOT_DIR" "$DEVICE_PERSISTENT_SCREENSHOT_DIR" || true

    # Unlock/wake the emulator screen before running instrumentation.
    adb shell input keyevent 82 || true

    # Suppress cold-boot system ANR dialogs (e.g., Pixel Launcher) so screenshots stay unobstructed.
    adb shell settings put global hide_error_dialogs 1 || true
    adb shell settings put secure anr_show_background 0 || true
    adb shell am broadcast -a android.intent.action.CLOSE_SYSTEM_DIALOGS >/dev/null 2>&1 || true

    # Install the debug APK before instrumentation so Android's
    # AccessibilityManagerService knows about the package when enabling
    # DeviceControlAccessibilityService below.
    echo "Installing debug APK: gradle -p android installDebug"
    if gradle -p android installDebug; then
      echo "Debug APK installed."
    else
      install_exit=$?
      if [[ "$E2E_EXIT" -eq 0 ]]; then
        E2E_EXIT="$install_exit"
      fi
      echo "::error::Layer 2 prerequisite (installDebug) failed with exit code ${install_exit}." >&2
    fi

    # Enable DeviceControlAccessibilityService via ADB and log the resulting settings.
    accessibility_setup_ok=true
    if ! adb shell settings put secure enabled_accessibility_services "$ACCESSIBILITY_SERVICE_COMPONENT"; then
      echo "::error::Failed to set enabled_accessibility_services to ${ACCESSIBILITY_SERVICE_COMPONENT}." >&2
      accessibility_setup_ok=false
    fi
    if ! adb shell settings put secure accessibility_enabled 1; then
      echo "::error::Failed to set accessibility_enabled to 1." >&2
      accessibility_setup_ok=false
    fi
    enabled_accessibility_services="$(adb shell settings get secure enabled_accessibility_services 2>/dev/null | tr -d '\r\n' || true)"
    accessibility_enabled="$(adb shell settings get secure accessibility_enabled 2>/dev/null | tr -d '\r\n' || true)"
    echo "enabled_accessibility_services: ${enabled_accessibility_services:-<unset>}"
    echo "accessibility_enabled: ${accessibility_enabled:-<unset>}"
    if [[ "$accessibility_setup_ok" != "true" && "$E2E_EXIT" -eq 0 ]]; then
      E2E_EXIT=1
    fi

    # Wait up to 10s for AccessibilityManagerService to bind the service enabled
    # above, and log the relevant dumpsys accessibility sections for CI diagnostics.
    accessibility_bound=false
    accessibility_dump=""
    for ((attempt = 1; attempt <= 20; attempt++)); do
      if ! accessibility_dump="$(adb shell dumpsys accessibility | tr -d '\r')"; then
        echo "::error::adb shell dumpsys accessibility failed while waiting for ${ACCESSIBILITY_SERVICE_COMPONENT} to bind (attempt ${attempt}/20)." >&2
        accessibility_setup_ok=false
        accessibility_dump=""
        break
      fi
      if awk '
        function is_match(s) { return s ~ /Controle Remoto Colab Tunnel|DeviceControlAccessibilityService/ }
        /Bound services/ {
          in_bound = 1
          if (is_match($0)) found = 1
          next
        }
        in_bound {
          trimmed = $0
          sub(/^[[:space:]]+/, "", trimmed)
          if (trimmed == "}" ||
              trimmed ~ /^(Enabled|Binding|Crashed) services/ ||
              trimmed ~ /^(Client list info|User state)/) {
            in_bound = 0
          } else if (is_match($0)) {
            found = 1
          }
        }
        END { exit(found ? 0 : 1) }
      ' <<<"$accessibility_dump"; then
        accessibility_bound=true
        break
      fi
      if [[ "$attempt" -lt 20 ]]; then
        sleep 0.5
      fi
    done

    if [[ "$accessibility_bound" == "true" ]]; then
      echo "DeviceControlAccessibilityService bound in dumpsys accessibility after ${attempt} attempt(s)."
    else
      echo "::warning::DeviceControlAccessibilityService was not observed as bound in dumpsys accessibility within 10s." >&2
    fi
    echo "dumpsys accessibility excerpts (Bound / Enabled / Crashed services):"
    awk '
      /Bound services|Enabled services|Crashed services|Controle Remoto Colab Tunnel|DeviceControlAccessibilityService|Service\[/ {
        if (count < 60) {
          print
          count++
        }
      }
    ' <<<"$accessibility_dump"

    if [[ "$accessibility_setup_ok" != "true" && "$E2E_EXIT" -eq 0 ]]; then
      E2E_EXIT=1
    fi

    # Best-effort screen recording for the Layer 2 run.
    adb shell screenrecord --time-limit 90 "$DEVICE_VIDEO_PATH" >/dev/null 2>&1 &
    SCREENRECORD_PID=$!
  fi

  echo "Running Layer 2: gradle -p android connectedDebugAndroidTest"
  if gradle -p android connectedDebugAndroidTest; then
    :
  else
    layer2_exit=$?
    if [[ "$E2E_EXIT" -eq 0 ]]; then
      E2E_EXIT="$layer2_exit"
    fi
    echo "::error::Layer 2 (connectedDebugAndroidTest) failed with exit code ${layer2_exit}." >&2
  fi
  fi
fi
