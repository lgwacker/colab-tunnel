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

set -euo pipefail

SKIP_UNIT_TESTS="${SKIP_UNIT_TESTS:-0}"
for arg in "$@"; do
  case "$arg" in
    --skip-unit-tests)
      SKIP_UNIT_TESTS=1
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
)

UNIT_EXIT=0
E2E_EXIT=0
SCREENRECORD_PID=""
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
  local exit_code
  exit_code=$?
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

  # Pull test-generated emulator screenshots. Prefer the uninstall-proof directory
  # under /data/local/tmp because AGP removes /sdcard/Android/data/<app> when it
  # uninstalls the APK at the end of connectedDebugAndroidTest.
  if adb shell test -d "$DEVICE_PERSISTENT_SCREENSHOT_DIR" 2>/dev/null; then
    echo "Pulling emulator screenshots from ${DEVICE_PERSISTENT_SCREENSHOT_DIR}..."
    adb pull "$DEVICE_PERSISTENT_SCREENSHOT_DIR/." "$EMULATOR_DIR/" || echo "Warning: failed to pull ${DEVICE_PERSISTENT_SCREENSHOT_DIR}." >&2
  else
    echo "No emulator screenshot directory found at ${DEVICE_PERSISTENT_SCREENSHOT_DIR}."
  fi
  if adb shell test -d "$DEVICE_SCREENSHOT_DIR" 2>/dev/null; then
    echo "Pulling emulator screenshots from ${DEVICE_SCREENSHOT_DIR}..."
    adb pull "$DEVICE_SCREENSHOT_DIR/." "$EMULATOR_DIR/" || echo "Warning: failed to pull ${DEVICE_SCREENSHOT_DIR}." >&2
  else
    echo "No emulator screenshot directory found at ${DEVICE_SCREENSHOT_DIR}."
  fi

  # Capture whatever is on screen at the end of the run.
  adb exec-out screencap -p > "$EMULATOR_DIR/final-screen.png" 2>/dev/null || true
  if [[ ! -s "$EMULATOR_DIR/final-screen.png" ]]; then
    rm -f "$EMULATOR_DIR/final-screen.png"
  fi

  # Pull screen recording only if the device produced a non-empty file.
  if adb shell test -s "$DEVICE_VIDEO_PATH" 2>/dev/null; then
    adb pull "$DEVICE_VIDEO_PATH" "$EMULATOR_DIR/e2e-run.mp4" || echo "Warning: failed to pull ${DEVICE_VIDEO_PATH}." >&2
  fi
  if [[ -f "$EMULATOR_DIR/e2e-run.mp4" && ! -s "$EMULATOR_DIR/e2e-run.mp4" ]]; then
    rm -f "$EMULATOR_DIR/e2e-run.mp4"
  fi

  # Save the tail of logcat for post-mortem debugging.
  adb logcat -d -t 500 > "$EMULATOR_DIR/logcat.txt" 2>/dev/null || true

  # Copy JUnit XML results produced by Gradle.
  local android_build_dir="$PWD/android/app/build"
  copy_xml_results "$UNIT_REPORT_DIR" \
    "$android_build_dir/test-results/testDebugUnitTest"
  copy_xml_results "$CONNECTED_REPORT_DIR" \
    "$android_build_dir/outputs/androidTest-results/connected/debug" \
    "$android_build_dir/outputs/androidTest-results/connected"

  # Layer 2 must produce at least 3 test-generated screenshots for a PASS verdict.
  local evidence_ok=true
  if [[ "$E2E_EXIT" -eq 0 && ( "$SKIP_UNIT_TESTS" == "1" || "$UNIT_EXIT" -eq 0 ) ]]; then
    local test_screenshot_count
    test_screenshot_count="$(find "$EMULATOR_DIR" -maxdepth 1 -type f \( -iname '*.png' -o -iname '*.jpg' \) ! -name 'final-screen.png' | wc -l | tr -d ' ')"
    if [[ "${test_screenshot_count:-0}" -lt 3 ]]; then
      echo "::error::Layer 2 completed with only ${test_screenshot_count:-0} test-generated screenshot(s) in ${EMULATOR_DIR}/ (expected at least 3 from AppSmokeE2ETest and DeviceControlE2ETest)." >&2
      evidence_ok=false
    fi
  fi

  local verdict="FAIL"
  if [[ "$exit_code" -eq 0 && "$E2E_EXIT" -eq 0 && "$evidence_ok" == "true" && ( "$SKIP_UNIT_TESTS" == "1" || "$UNIT_EXIT" -eq 0 ) ]]; then
    verdict="PASS"
  fi

  local report_ok=true
  if ! python3 - "$ARTIFACTS_DIR" "$verdict" "$exit_code" "$UNIT_EXIT" "$E2E_EXIT" \
      "$DEVICE_MODEL" "$DEVICE_RELEASE" "$DEVICE_API" "$DEVICE_ABI" "$DEVICE_WM_SIZE" "$SKIP_UNIT_TESTS" <<'PY'
import os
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

EXPECTED_SNAPSHOTS = [
    "01-onboarding.png",
    "02-dashboard-connected.png",
    "03-dashboard-standby.png",
    "04-settings-sheet.png",
    "05-dashboard-device-control-armed.png",
    "06-device-control-onboarding.png",
    "07-device-control-security-audit.png",
    "08-device-control-security-controls.png",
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

lines = [
    "# Android E2E Visual Report",
    "",
    f"- **Verdict:** {verdict}",
    layer1_summary,
    f"- **Layer 2 (`connectedDebugAndroidTest`) exit code:** {e2e_exit}",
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
    ("Instrumented E2E (`connectedDebugAndroidTest`)", connected),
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
