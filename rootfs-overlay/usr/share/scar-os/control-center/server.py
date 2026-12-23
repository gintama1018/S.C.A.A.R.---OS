#!/usr/bin/env python3
"""Local loopback-only backend for the S.C.A.A.R. OS Sahara Control Center."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import threading
import urllib.parse

STATIC_INDEX = Path("/usr/share/scar-os/control-center/index.html")
TOKEN = secrets.token_urlsafe(24)

ALLOWED_MODES = ("auto", "build-max", "battery")

LAUNCH_COMMANDS = {
    "terminal": ["foot"],
    "browser": ["/usr/local/bin/scar-chromium"],
    "bench": [
        "foot",
        "-T",
        "S.C.A.A.R. Benchmark",
        "sh",
        "-c",
        "scar-ctl bench --quick; echo; printf 'Press Enter to close...'; read -r _",
    ],
    "help": [
        "foot",
        "-T",
        "S.C.A.A.R. Help & Shortcuts",
        "sh",
        "-c",
        "scar-help; echo; printf 'Press Enter to close...'; read -r _",
    ],
    "files": ["thunar"],
    "wifi": ["foot", "-T", "S.C.A.A.R. Wi-Fi (nmtui)", "nmtui"],
    "audit": [
        "foot",
        "-T",
        "S.C.A.A.R. Security Audit",
        "sh",
        "-c",
        "scar-audit; echo; printf 'Press Enter to close...'; read -r _",
    ],
}


def read_mem_mib() -> tuple[int, int]:
    total_kb = 0
    avail_kb = 0
    try:
        for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
            if line.startswith("MemTotal:"):
                total_kb = int(line.split()[1])
            elif line.startswith("MemAvailable:"):
                avail_kb = int(line.split()[1])
    except (OSError, ValueError, IndexError):
        pass
    total_mib = total_kb // 1024
    used_mib = max(0, (total_kb - avail_kb) // 1024)
    return used_mib, total_mib


def read_zram_info() -> tuple[float, float]:
    try:
        parts = Path("/sys/block/zram0/mm_stat").read_text(encoding="utf-8").split()
        orig = int(parts[0])
        comp = int(parts[1])
        orig_mib = orig / (1024 * 1024)
        ratio = (orig / comp) if comp > 0 else 0.0
        return round(orig_mib, 1), round(ratio, 1)
    except (OSError, ValueError, IndexError):
        return 0.0, 0.0


def read_sched_status() -> dict:
    data = {
        "state": "unavailable",
        "ops": "none",
        "mode": "unknown",
        "bg_frozen": False,
        "slices_ms": [0, 0, 0],
    }
    try:
        res = subprocess.run(
            ["scar-ctl", "status", "--json"],
            capture_output=True,
            text=True,
            timeout=2,
            check=False,
        )
        if res.stdout.strip():
            parsed = json.loads(res.stdout.strip())
            if isinstance(parsed, dict):
                data.update(parsed)
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
        pass

    try:
        freeze_val = Path("/sys/fs/cgroup/bgbrowser.slice/cgroup.freeze").read_text(
            encoding="utf-8"
        ).strip()
        data["bg_frozen"] = freeze_val == "1"
    except OSError:
        pass
    return data


def read_sched_stats() -> dict:
    stats = {
        "dispatch_total": 0,
        "preempt_kicks": 0,
        "anti_starve": 0,
        "local_fastpath": 0,
    }
    try:
        res = subprocess.run(
            ["scar-ctl", "stats"],
            capture_output=True,
            text=True,
            timeout=2,
            check=False,
        )
        for line in res.stdout.splitlines():
            if ":" not in line:
                continue
            k, v = line.split(":", 1)
            key = k.strip()
            if key in stats:
                try:
                    stats[key] = int(v.strip())
                except ValueError:
                    pass
    except (OSError, subprocess.SubprocessError):
        pass
    return stats


def notify_mode(mode: str, frozen: bool) -> None:
    if not os.environ.get("WAYLAND_DISPLAY") or not shutil.which("notify-send"):
        return
    if mode == "build-max":
        title = "Build-Max Engaged"
        body = "bgbrowser.slice frozen — full cores reserved for builds"
        urgency = "normal"
    elif mode == "battery":
        title = "Battery Profile Active"
        body = "Longer slices enabled to reduce wakeups"
        urgency = "low"
    else:
        state = "frozen" if frozen else "active"
        title = "Auto Mode Restored"
        body = f"bgbrowser.slice {state} — balanced desktop scheduling"
        urgency = "low"
    subprocess.Popen(
        ["notify-send", "-u", urgency, "-t", "2500", title, body],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )


def refresh_waybar() -> None:
    subprocess.run(
        ["pkill", "-USR1", "-f", "scar-ctl statusbar"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    subprocess.run(
        ["pkill", "-x", "-RTMIN+9", "waybar"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    )


def build_status_payload() -> dict:
    sched = read_sched_status()
    stats = read_sched_stats()
    ram_used, ram_total = read_mem_mib()
    zram_mib, zram_ratio = read_zram_info()
    try:
        load_1m = round(os.getloadavg()[0], 2)
    except OSError:
        load_1m = 0.0
    cpus = os.cpu_count() or 1
    try:
        krel = os.uname().release
    except OSError:
        krel = "unknown"

    return {
        "kernel": krel,
        "cpus": cpus,
        "load_1m": load_1m,
        "ram_used_mib": ram_used,
        "ram_total_mib": ram_total,
        "zram_orig_mib": zram_mib,
        "zram_ratio": zram_ratio,
        "scheduler": sched,
        "stats": stats,
    }


def make_handler(bound_port: int):
    expected_host = f"127.0.0.1:{bound_port}"

    class SaharaHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

        def _valid_host(self) -> bool:
            return self.headers.get("Host", "") == expected_host

        def _valid_token(self) -> bool:
            return secrets.compare_digest(self.headers.get("X-Scar-Token", ""), TOKEN)

        def _send_json(self, status: int, payload: dict) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:  # noqa: N802
            if not self._valid_host():
                self.send_error(403, "Forbidden host")
                return
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path in ("/", "/index.html"):
                if not STATIC_INDEX.is_file():
                    self.send_error(404, "Missing UI index")
                    return
                html = STATIC_INDEX.read_text(encoding="utf-8")
                html = html.replace("__SCAR_TOKEN__", TOKEN)
                raw = html.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return
            if parsed.path == "/api/status":
                if not self._valid_token():
                    self._send_json(403, {"error": "Invalid token"})
                    return
                self._send_json(200, build_status_payload())
                return
            self.send_error(404, "Not found")

        def do_POST(self) -> None:  # noqa: N802
            if not self._valid_host() or not self._valid_token():
                self._send_json(403, {"error": "Forbidden"})
                return
            parsed = urllib.parse.urlparse(self.path)
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._send_json(400, {"error": "Invalid Content-Length"})
                return
            if length < 0 or length > 4096:
                self._send_json(400, {"error": "Payload out of bounds"})
                return
            raw_body = self.rfile.read(length)
            try:
                payload = json.loads(raw_body.decode("utf-8") or "{}")
            except (UnicodeDecodeError, json.JSONDecodeError):
                self._send_json(400, {"error": "Invalid JSON"})
                return
            if not isinstance(payload, dict):
                self._send_json(400, {"error": "Expected JSON object"})
                return

            if parsed.path == "/api/mode":
                mode = str(payload.get("mode", "")).strip()
                if mode not in ALLOWED_MODES:
                    self._send_json(400, {"error": "Unsupported mode"})
                    return
                res = subprocess.run(
                    ["scar-ctl", "mode", mode],
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=False,
                )
                refresh_waybar()
                updated = build_status_payload()
                if res.returncode != 0:
                    self._send_json(
                        500,
                        {
                            "ok": False,
                            "error": (res.stderr or res.stdout).strip() or "scar-ctl failed",
                            "status": updated,
                        },
                    )
                    return
                notify_mode(mode, bool(updated["scheduler"].get("bg_frozen")))
                self._send_json(200, {"ok": True, "status": updated})
                return

            if parsed.path == "/api/launch":
                action = str(payload.get("action", "")).strip()
                cmd = LAUNCH_COMMANDS.get(action)
                if cmd is None:
                    self._send_json(400, {"error": "Unsupported launch action"})
                    return
                try:
                    subprocess.Popen(
                        cmd,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        start_new_session=True,
                    )
                except OSError as exc:
                    self._send_json(500, {"ok": False, "error": str(exc)})
                    return
                self._send_json(200, {"ok": True, "action": action})
                return

            self.send_error(404, "Not found")

    return SaharaHandler


def find_chromium() -> str | None:
    for cand in ("/usr/bin/chromium", "/usr/bin/chromium-browser", "/usr/bin/google-chrome"):
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return None


def main() -> int:
    if "--check" in sys.argv[1:]:
        print("scar-center server syntax ok")
        return 0

    server = ThreadingHTTPServer(("127.0.0.1", 0), BaseHTTPRequestHandler)
    port = server.server_address[1]
    server.RequestHandlerClass = make_handler(port)

    srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
    srv_thread.start()

    url = f"http://127.0.0.1:{port}/"
    chromium = find_chromium()
    if chromium is None:
        print(f"Sahara Control Center running at {url} (Chromium not found)", file=sys.stderr)
        try:
            srv_thread.join()
        except KeyboardInterrupt:
            pass
        server.shutdown()
        return 0

    profile_dir = Path("/tmp/scar-center-profile")
    profile_dir.mkdir(parents=True, exist_ok=True)
    cmd = [
        chromium,
        f"--app={url}",
        f"--user-data-dir={profile_dir}",
        "--ozone-platform=wayland",
        "--enable-features=UseOzonePlatform,WaylandWindowDecorations",
        "--blink-settings=preferredColorScheme=1",
        "--disk-cache-dir=/tmp/chrome-cache",
        "--window-size=980,680",
        "--no-first-run",
        "--no-default-browser-check",
    ]
    try:
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        proc.wait()
    finally:
        server.shutdown()
        server.server_close()
        shutil.rmtree(profile_dir, ignore_errors=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
