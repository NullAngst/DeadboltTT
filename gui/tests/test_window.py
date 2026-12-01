"""Offscreen smoke test: the window builds and handles daemon signals with no daemon running."""

import itertools
import os

import pytest

pytest.importorskip("PyQt6.QtWidgets")


@pytest.fixture(scope="module")
def app():
    from PyQt6.QtWidgets import QApplication

    return QApplication.instance() or QApplication([])


def test_window_builds_without_daemon(app, tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    from deadbolt_gui.window import PAGES, MainWindow

    w = MainWindow(app, start_hidden=True)
    assert w.minimumWidth() == 900
    assert w.width() == 1100
    assert w.height() == 720
    for i in range(len(PAGES)):
        w.sidebar.setCurrentRow(i)
    status = {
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
        "signatures": {"engine": "1.4.6", "updated": 0, "age_days": 0, "engine_outdated": False},
        "last_scan": None,
        "quarantine_count": 0,
        "network_blocks": 0,
        "paused_until": None,
        "setup_done": True,
        "overflow_count": 0,
    }
    w.on_signal("Status", "StatusChanged", status)
    assert w.pages["Dashboard"].tiles["realtime"].value.text() == "On"
    w.pages["Scan"].job = "j"
    w.pages["Scan"].on_signal(
        "Scan",
        "Progress",
        {
            "job": "j",
            "state": "running",
            "total": 10,
            "done": 5,
            "current": "/x",
            "found": 0,
            "fallback": False,
        },
    )
    assert w.pages["Scan"].bar.value() == 50
    for key in ["system", "light", "dark", "verdigris", "kawaii-light", "kawaii-dark"]:
        w.set_theme(key)
    w.quit()


def test_gui_refuses_root(monkeypatch):
    import deadbolt_gui.app as entry

    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr("sys.argv", ["deadbolt"])
    with pytest.raises(SystemExit) as e:
        entry.main()
    assert e.value.code == 2


def test_layout_has_no_overlaps(app, tmp_path, monkeypatch):
    """Sidebar rows keep one height whatever is selected, and the service-down
    banner is not shown twice on the Dashboard."""
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    from deadbolt_gui.window import PAGES, MainWindow

    w = MainWindow(app, start_hidden=False)
    assert not w.daemon.up
    sb = w.sidebar
    for sel in range(len(PAGES)):
        sb.setCurrentRow(sel)
        app.processEvents()
        rects = [sb.visualItemRect(sb.item(i)) for i in range(sb.count())]
        assert len({r.height() for r in rects}) == 1
        for a, b in itertools.pairwise(rects):
            assert a.bottom() < b.top()
        on_dash = PAGES[sel][0] == "Dashboard"
        assert w.down_wrap.isVisible() is not on_dash
    sb.setCurrentRow(0)
    assert "not running" in w.pages["Dashboard"].banner.label.text()
    w.quit()


def test_uncaught_slot_errors_are_logged(capsys):
    import deadbolt_gui.app as entry

    try:
        raise ValueError("boom")
    except ValueError as e:
        entry.log_uncaught(type(e), e, e.__traceback__)
    err = capsys.readouterr().err
    assert "keeps running" in err
    assert "ValueError: boom" in err
