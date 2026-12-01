"""The GUI against a stand-in daemon on a private bus.

The other window tests run with no daemon, so no D-Bus reply ever reaches the
GUI. This one starts its own dbus-daemon, puts mock_daemon.py on it, and runs
the real window in a child process, so a slot that throws (which PyQt6 turns
into an abort) fails the test instead of passing silently.
"""

import os
import shutil
import subprocess
import sys
import textwrap
import time

import pytest

pytest.importorskip("PyQt6.QtDBus")

HERE = os.path.dirname(os.path.abspath(__file__))
GUI = os.path.dirname(HERE)

DRIVER = textwrap.dedent(
    """
    import sys
    sys.path.insert(0, {gui!r})
    from PyQt6.QtCore import QTimer
    from PyQt6.QtWidgets import QApplication
    from deadbolt_gui.window import PAGES, MainWindow

    app = QApplication([])
    w = MainWindow(app, start_hidden=False)
    steps = list(range(len(PAGES))) + [0]

    def next_page():
        if steps:
            w.sidebar.setCurrentRow(steps.pop(0))
            QTimer.singleShot(150, next_page)
            return
        d = w.pages["Dashboard"]
        print("up", w.daemon.up)
        print("status", w.status is not None)
        print("settings", w.settings is not None)
        print("reqs", w.reqs is not None)
        print("realtime", d.tiles["realtime"].value.text())
        print("banner", d.banner.label.text())
        print("down_banner_visible", w.down_banner.isVisible())
        w.quit()

    QTimer.singleShot(400, next_page)
    sys.exit(app.exec())
    """
).format(gui=GUI)


@pytest.fixture
def private_bus(tmp_path):
    exe = shutil.which("dbus-daemon")
    if not exe:
        pytest.skip("dbus-daemon is not installed")
    conf = tmp_path / "bus.conf"
    conf.write_text(
        "<!DOCTYPE busconfig PUBLIC '-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN' "
        "'http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd'>"
        "<busconfig><type>session</type>"
        f"<listen>unix:dir={tmp_path}</listen>"
        "<policy context='default'><allow send_destination='*' eavesdrop='true'/>"
        "<allow eavesdrop='true'/><allow own='*'/></policy></busconfig>"
    )
    bus = subprocess.Popen(
        [exe, "--config-file", str(conf), "--nofork", "--print-address=1"],
        stdout=subprocess.PIPE,
        text=True,
    )
    addr = bus.stdout.readline().strip()
    assert addr, "dbus-daemon printed no address"
    env = dict(os.environ, DBUS_SYSTEM_BUS_ADDRESS=addr, QT_QPA_PLATFORM="offscreen")
    yield env
    bus.terminate()
    bus.wait(5)


def test_window_talks_to_daemon(private_bus, tmp_path):
    env = dict(private_bus, XDG_CONFIG_HOME=str(tmp_path / "cfg"))
    mock = subprocess.Popen(
        [sys.executable, os.path.join(HERE, "mock_daemon.py")],
        env=env,
        stdout=subprocess.PIPE,
        text=True,
    )
    try:
        assert mock.stdout.readline().strip() == "ready"
        r = subprocess.run(
            [sys.executable, "-c", DRIVER],
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
    finally:
        mock.terminate()
        calls = mock.communicate(timeout=5)[0]
    assert r.returncode == 0, f"GUI exited {r.returncode}\n{r.stderr}"
    assert "Traceback" not in r.stderr, r.stderr
    out = dict(line.split(" ", 1) for line in r.stdout.splitlines() if " " in line)
    assert out["up"] == "True"
    assert out["status"] == "True"
    assert out["settings"] == "True"
    assert out["reqs"] == "True"
    assert out["realtime"] == "On"
    assert out["banner"] == "Your computer is protected."
    assert out["down_banner_visible"] == "False"
    for name in ("Status.GetStatus", "Settings.Get", "Quarantine.List", "Network.Apps", "Settings.History"):
        assert name in calls, f"{name} never reached the daemon"


def test_window_survives_daemon_going_away(private_bus, tmp_path):
    """The service stops while the window is open: banner comes back, no crash."""
    env = dict(private_bus, XDG_CONFIG_HOME=str(tmp_path / "cfg"))
    mock = subprocess.Popen(
        [sys.executable, os.path.join(HERE, "mock_daemon.py")], env=env, stdout=subprocess.PIPE, text=True
    )
    assert mock.stdout.readline().strip() == "ready"
    driver = DRIVER.replace(
        "QTimer.singleShot(400, next_page)",
        "QTimer.singleShot(400, lambda: (print('kill', flush=True), sys.stdin.readline(), "
        "QTimer.singleShot(800, lambda: (print('banner', "
        "w.pages['Dashboard'].banner.label.text()), w.quit()))))",
    )
    gui = subprocess.Popen(
        [sys.executable, "-c", driver],
        env=env,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        assert gui.stdout.readline().strip() == "kill"
        mock.terminate()
        mock.wait(5)
        time.sleep(0.2)
        gui.stdin.write("\n")
        gui.stdin.flush()
        out, err = gui.communicate(timeout=30)
    finally:
        if mock.poll() is None:
            mock.kill()
        if gui.poll() is None:
            gui.kill()
    assert gui.returncode == 0, err
    assert "Traceback" not in err, err
    assert "not running" in out


def test_first_run_wizard_and_frozen_dialog(private_bus, tmp_path):
    """setup_done false opens the wizard; an Incident signal opens the frozen dialog."""
    env = dict(
        private_bus,
        XDG_CONFIG_HOME=str(tmp_path / "cfg"),
        DEADBOLT_MOCK_FIRST_RUN="1",
        DEADBOLT_MOCK_INCIDENT="1",
    )
    mock = subprocess.Popen(
        [sys.executable, os.path.join(HERE, "mock_daemon.py")], env=env, stdout=subprocess.PIPE, text=True
    )
    driver = DRIVER.replace(
        "QTimer.singleShot(400, next_page)",
        textwrap.dedent(
            """
            from deadbolt_gui.dialogs import FrozenDialog, SetupWizard

            def check():
                tops = QApplication.topLevelWidgets()
                wiz = [t for t in tops if isinstance(t, SetupWizard) and t.isVisible()]
                print("wizard", len(wiz))
                if wiz:
                    wiz[0].run_step()
                print("frozen", len(w.frozen_dialogs))
                QTimer.singleShot(500, w.quit)

            QTimer.singleShot(3000, check)
            """
        ),
    )
    try:
        assert mock.stdout.readline().strip() == "ready"
        r = subprocess.run(
            [sys.executable, "-c", driver], env=env, capture_output=True, text=True, timeout=60, check=False
        )
    finally:
        mock.terminate()
        calls = mock.communicate(timeout=5)[0]
    assert r.returncode == 0, r.stderr
    assert "Traceback" not in r.stderr, r.stderr
    assert "wizard 1" in r.stdout
    assert "frozen 1" in r.stdout
    assert "Settings.SetupStep network-preview" in calls
    assert "Settings.SetupStep kernel" in calls
