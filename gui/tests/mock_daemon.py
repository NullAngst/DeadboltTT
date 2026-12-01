"""A stand-in deadboltd for GUI tests.

Owns io.github.nullangst.Deadbolt1 on whatever bus DBUS_SYSTEM_BUS_ADDRESS
points at, answers the read-only methods the pages call with canned JSON in
the daemon's shapes, and emits StatusChanged once a second. Point it at a
private dbus-daemon, never the real system bus.

    python3 mock_daemon.py
"""

from __future__ import annotations

import json
import os
import sys

from PyQt6.QtCore import QCoreApplication, QObject, QTimer, pyqtClassInfo, pyqtSignal, pyqtSlot
from PyQt6.QtDBus import QDBusAbstractAdaptor, QDBusConnection

SERVICE = "io.github.nullangst.Deadbolt1"
PATH = "/io/github/nullangst/Deadbolt1"
PREFIX = "io.github.nullangst.Deadbolt1"

STATUS = {
    "level": "green",
    "reason": "Your computer is protected.",
    "fix": "",
    "realtime": {"enabled": True, "running": True, "mode": "blocking"},
    "shield": {
        "enabled": True,
        "running": True,
        "protected": ["/home"],
        "unprotected": [],
        "canaries": 24,
        "frozen": 0,
    },
    "signatures": {"engine": "1.5.4", "updated": 0, "age_days": 0, "engine_outdated": False},
    "last_scan": None,
    "quarantine_count": 0,
    "network_blocks": 0,
    "paused_until": None,
    "setup_done": True,
    "overflow_count": 0,
}

SETTINGS = {
    "actions": {
        "realtime": "quarantine",
        "manual": "ask",
        "scheduled": "quarantine",
        "ransomware": "quarantine",
    },
    "realtime": {
        "enabled": True,
        "include_paths": ["/home", "/tmp", "/var/tmp", "/opt", "/usr/local", "/srv"],  # noqa: S108
        "exclude_paths": [],
        "max_file_mb": 25,
        "exclude_root": False,
        "prevention": True,
    },
    "scan": {
        "detect_pua": False,
        "max_file_mb": 100,
        "max_scan_mb": 400,
        "max_recursion": 17,
        "scan_archive": True,
        "alert_encrypted": False,
        "one_filesystem": True,
        "max_threads": 4,
        "exclusions": [],
        "custom_paths": [],
    },
    "schedules": [
        {"profile": "quick", "on_calendar": "Sun *-*-* 03:00:00", "enabled": True, "skip_on_battery": True}
    ],
    "shield": {
        "enabled": True,
        "sensitivity": "normal",
        "watch_paths": ["/home", "/srv", "/mnt"],
        "ignore": [],
        "window_secs": 20,
    },
    "quarantine": {"auto_delete_days": 30},
    "network": {"deny_tmp": False},
    "usb": {"autoscan": "ask"},
    "history": {"retention_days": 180},
}

REQUIREMENTS = {
    "package_manager": "apt",
    "rows": [
        {
            "tool": "clamd",
            "required": True,
            "installed": True,
            "version": "1.5.4",
            "feature": "Scanning",
            "package": "clamav-daemon",
            "install_hint": "",
            "running": True,
        },
        {
            "tool": "lynis",
            "required": False,
            "installed": False,
            "version": "",
            "feature": "Hardening audit",
            "package": "lynis",
            "install_hint": "sudo apt install lynis",
            "running": None,
        },
    ],
    "kernel": [{"name": "fanotify", "ok": True, "detail": "blocking", "required": True}],
    "install_command": "sudo apt install lynis",
    "missing_required": False,
}

# DEADBOLT_MOCK_FIRST_RUN=1 makes the GUI open the setup wizard.
STATUS["setup_done"] = os.environ.get("DEADBOLT_MOCK_FIRST_RUN") != "1"

INCIDENT = {
    "id": "inc-1",
    "time": 0,
    "app": "evil",
    "exe": "/home/x/evil",
    "pid": 4242,
    "uid": 1000,
    "user": "x",
    "cgroup": "",
    "freeze_method": "cgroup",
    "score": 120,
    "signals": ["rename to unknown extension"],
    "files": ["/home/x/a.docx"],
    "binary_signature": None,
    "state": "frozen",
}

# Every call the GUI makes, by what it gets back. The log lets tests check
# that each call landed.
CALLS: list[str] = []


def j(v) -> str:
    return json.dumps(v)


def log(name: str) -> None:
    CALLS.append(name)
    print(name, flush=True)


@pyqtClassInfo("D-Bus Interface", f"{PREFIX}.Status")
class Status(QDBusAbstractAdaptor):
    StatusChanged = pyqtSignal(str)
    ProtectionChanged = pyqtSignal(str)
    UsbMounted = pyqtSignal(str)

    @pyqtSlot(result=str)
    def GetStatus(self):
        log("Status.GetStatus")
        return j(STATUS)

    @pyqtSlot(bool, result=str)
    def Requirements(self, _refresh):
        log("Status.Requirements")
        return j(REQUIREMENTS)

    @pyqtSlot(result=str)
    def Version(self):
        log("Status.Version")
        return "1.1.0"


@pyqtClassInfo("D-Bus Interface", f"{PREFIX}.Settings")
class Settings(QDBusAbstractAdaptor):
    ToolFinished = pyqtSignal(str)

    @pyqtSlot(result=str)
    def Get(self):
        log("Settings.Get")
        return j(SETTINGS)

    @pyqtSlot(str, result=str)
    def History(self, _f):
        log("Settings.History")
        return j([{"time": 0, "kind": "scan", "summary": "Quick scan, 0 threats", "detail": ""}])

    @pyqtSlot(str, result=str)
    def SetupStep(self, step):
        log(f"Settings.SetupStep {step}")
        if step == "network-preview":
            return j({"available": True, "uses_ui": True})
        return j({"step": step, "ok": True})

    @pyqtSlot(result=str)
    def StartupItems(self):
        log("Settings.StartupItems")
        return j([])


@pyqtClassInfo("D-Bus Interface", f"{PREFIX}.Shield")
class Shield(QDBusAbstractAdaptor):
    Incident = pyqtSignal(str)
    Decided = pyqtSignal(str)

    @pyqtSlot(result=str)
    def Frozen(self):
        log("Shield.Frozen")
        return j([])

    @pyqtSlot(result=str)
    def Incidents(self):
        log("Shield.Incidents")
        return j([])

    @pyqtSlot(result=str)
    def Canaries(self):
        log("Shield.Canaries")
        return j([{"path": "/home/x/.canary.pdf", "present": True, "unchanged": True}])

    @pyqtSlot(result=str)
    def Allowlist(self):
        log("Shield.Allowlist")
        return j([])


@pyqtClassInfo("D-Bus Interface", f"{PREFIX}.Quarantine")
class Quarantine(QDBusAbstractAdaptor):
    @pyqtSlot(result=str)
    def List(self):
        log("Quarantine.List")
        return j([])


@pyqtClassInfo("D-Bus Interface", f"{PREFIX}.Network")
class Network(QDBusAbstractAdaptor):
    @pyqtSlot(result=bool)
    def Available(self):
        log("Network.Available")
        return True

    @pyqtSlot(result=str)
    def Apps(self):
        log("Network.Apps")
        return j(
            [
                {
                    "name": "curl",
                    "kind": "native",
                    "target": "/usr/bin/curl",
                    "blocked": False,
                    "allow_lan": False,
                }
            ]
        )

    @pyqtSlot(result=str)
    def Connections(self):
        log("Network.Connections")
        return j([])

    @pyqtSlot(result=str)
    def RecentlyBlocked(self):
        log("Network.RecentlyBlocked")
        return j([])


@pyqtClassInfo("D-Bus Interface", f"{PREFIX}.Scan")
class Scan(QDBusAbstractAdaptor):
    Progress = pyqtSignal(str)
    Detection = pyqtSignal(str)
    Finished = pyqtSignal(str)


def main() -> int:
    app = QCoreApplication(sys.argv)
    bus = QDBusConnection.systemBus()
    if not bus.isConnected():
        print("mock_daemon: no bus at DBUS_SYSTEM_BUS_ADDRESS", file=sys.stderr)
        return 1
    root = QObject()
    status = Status(root)
    shield = Shield(root)
    for cls in (Settings, Quarantine, Network, Scan):
        cls(root)
    if not bus.registerObject(PATH, root, QDBusConnection.RegisterOption.ExportAdaptors):
        print("mock_daemon: could not register the object", file=sys.stderr)
        return 1
    if not bus.registerService(SERVICE):
        print("mock_daemon: could not own the name", file=sys.stderr)
        return 1
    tick = QTimer()
    tick.setInterval(1000)
    tick.timeout.connect(lambda: status.StatusChanged.emit(j(STATUS)))
    tick.start()
    if os.environ.get("DEADBOLT_MOCK_INCIDENT") == "1":
        QTimer.singleShot(1500, lambda: shield.Incident.emit(j(INCIDENT)))
    print("ready", flush=True)
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
