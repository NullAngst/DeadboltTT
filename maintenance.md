# Maintenance

How to check Deadbolt and keep it current every couple of months. The monthly security review in `docs/MONTHLY_REVIEW.md` is the deeper version of this; on months you only have twenty minutes, do this list.

## Every couple of months

1. Pull and update crates: `git pull && cargo update`, since releases should ship current crates and nothing is pinned.
2. Check for known-vulnerable crates: `cargo audit && cargo deny check`. A failure here blocks a release in CI too.
3. Build and test: `cargo clippy --all-targets -- -D warnings && cargo test`, then `QT_QPA_PLATFORM=offscreen python3 -m pytest gui/`. `gui/tests/test_bus.py` starts a private `dbus-daemon` and runs the real window against `gui/tests/mock_daemon.py`, so it needs `dbus-daemon` installed (it skips without it). It is the test that catches a PyQt6 API change in the D-Bus reply path.
4. Lint the rest: `pipx run ruff check gui/` (or whichever way you run ruff) and `shellcheck tools/deadbolt-shield-test scripts/*.sh packaging/*.sh packaging/scripts/*.sh`.
5. Check ClamAV: `clamd --version` against the ClamAV releases page. If your distro is behind on a security fix, the dashboard says so ("a ClamAV security update is waiting"). Update through your package manager, never by bundling. After a ClamAV update, `deadboltctl doctor` should still show clamd ok and, on AppArmor systems, the "AppArmor profile deadbolt-clamd" kernel row ok.
6. Check OpenSnitch: compare `opensnitchd -version` with its releases, and skim its issue tracker for rule-matching bugs. If CI moves to a newer OpenSnitch, raise `min_version` for opensnitchd in `data/packages.toml` to match, since that is what System requirements flags as too old.
7. Check the GitHub Actions in `.github/workflows/`: for each `uses:` line, look at the action's repo for a new major version or a security notice, and bump the tag if there is one.
8. Run the live tests on a real machine: `deadboltctl test eicar` and `deadboltctl test shield`. Both should pass.
9. Look at near misses: `deadboltctl history --kind shield`. A legit tool scoring 50 to 99 again and again is a candidate for the allowlist, or a sign the scoring needs a look.
10. Publish a release so the packages rebuild with current dependencies, and add an entry to `changes.md`. On GitHub: Releases, Draft a new release, create a new tag like `v1.3.0` (lowercase or uppercase v, then a number), Publish. Then Actions, Release, Run workflow, pick that tag under "Use workflow from", and run it. It builds from the tag and attaches the .deb, .rpm, source tarball and SHA256SUMS to that release. Same steps for a rebuild; the files get replaced.

## When something breaks

- The window closes on its own: run `deadbolt` from a terminal. Errors inside the window print a traceback there and the window stays up, so the traceback names the file and line. Ctrl-C in that terminal quits right away.
- Daemon won't start: `journalctl -u deadboltd -b`. The two refusals it prints on purpose are "inside a container" and a self-protection problem (one of its folders is writable by someone other than root). Fix the permission, don't loosen the check.
- Red banner "Missing required packages": Settings, System requirements has the install command. Copy, paste, done. `deadboltctl doctor` prints the same table on a server.
- Real-time says notify-only: the kernel lacks `CONFIG_FANOTIFY_ACCESS_PERMISSIONS`. Nothing to fix in Deadbolt.
- A filesystem shows as unprotected: it refused a fanotify mark (network filesystems usually do). That's a fact about the filesystem, and the dashboard says so instead of failing silently.
- Scans or quarantine fail with "Function not implemented (os error 38)": a seccomp setting in a unit is answering a syscall with ENOSYS. `RestrictSUIDSGID=yes` does this to openat2, and the worker's file helpers handle that by walking the path with openat. If a new hardening option or systemd release blocks another call, the "Worker tests under the unit's seccomp settings" CI step should catch it. Run the same `systemd-run` line from the workflow locally to check.
- An app shows as blocked but still connects: check `/var/log/opensnitchd.log` for "Ruleset changed due to" followed by the rule file name. If it's missing, opensnitchd didn't pick up the file; `sudo systemctl restart opensnitch` loads every rule on disk. After an OpenSnitch upgrade, check `liveReloadWorker` in its `daemon/rule/loader.go` still reloads on Write events, since Deadbolt's rule writes depend on that.
- Banner says the shield is watching nothing: `deadboltctl status --json` shows `shield.protected` and `shield.unprotected`. Every watched folder sits on a read-only filesystem or one that refuses fanotify marks. If that's wrong for your system, it's a bug in the mount check in `crates/deadbolt-shield/src/monitor.rs`.
- A legit app keeps getting frozen: choose Always allow (root-owned binaries only), or add an exclusion for the folder it works in.
- deadbolt-clamd shows STOPPED on Debian, Ubuntu or openSUSE: check `journalctl -k | grep 'apparmor="DENIED"'`. If the denials name `/usr/sbin/clamd`, the distro's clamd profile was applied instead of Deadbolt's. Load Deadbolt's with `sudo apparmor_parser -r /etc/apparmor.d/deadbolt-clamd`, then `sudo systemctl restart deadbolt-clamd`. If the denials name `deadbolt-clamd`, a new ClamAV release touches a path the profile doesn't cover: add it in `/etc/apparmor.d/local/deadbolt-clamd` to get running again, and in `data/apparmor/deadbolt-clamd` for the next release.
- clamd and the distro's clamav-daemon both running: an upgrade brought the distro unit back. The daemon re-masks it on the next package transaction; to do it now, run the wizard's clamd step again (`deadboltctl setup`).

## Where things live

- Settings: `/etc/deadbolt/deadbolt.toml` (the generated `/etc/deadbolt/clamd.conf` is overwritten, so don't edit it)
- State: `/var/lib/deadbolt` (history database, incidents, allowlist, canary list, quarantine)
- Logs: `journalctl -u deadboltd -u deadbolt-worker -u deadbolt-clamd -u deadbolt-clamonacc`, plus `/var/log/deadbolt/onaccess.log`
- Per-user GUI settings: `~/.config/deadbolt/gui.json`
