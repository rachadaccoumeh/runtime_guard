"""A server check for the text of RuntimeGuard.serverReport(). See server.md.

Python 3.9 or later, no packages. Run this file to test it: python3 server_report.py
The values at the end are fixed, so a server in another language can use the same tests.
"""

import hashlib
import hmac
import json
import secrets
import time

# The checks that your app selects and that must answer. A threat of one of them refuses the
# action, so leave out the checks that honest users fail. Use one list for each system.
EXPECTED = {"hooks", "appIntegrity"}
LOWEST_APP_VERSION = 42
CHALLENGE_SECONDS = 120
MAX_REPORT_BYTES = 65536

# shortcut: the memory of one process. In production use a database that reads and
# deletes a challenge in one step, or two requests can use it at the same time.
challenges = {}


def new_challenge(user, action, now=None):
    """Call it when the signed-in user starts the action."""
    challenge = secrets.token_urlsafe(32)
    end = (time.time() if now is None else now) + CHALLENGE_SECONDS
    challenges[challenge] = (user, action, end)
    return challenge


def report_hash(report):
    return hashlib.sha256(report).hexdigest()


def check_report(user, action, report, proved_hash, app_version, now=None):
    """Gives "ok", "ask_more: ..." or "refuse: ...".

    report:      the bytes that the server received, not changed and not read before.
    proved_hash: the hash from a device proof that you verified before this call.
    app_version: a number, from that proof when it has one, else from the request.
                 Play Integrity gives versionCode as text: use int().
    """
    # First the hash of the received bytes. Before it, the text can be from anyone.
    if len(report) > MAX_REPORT_BYTES or not hmac.compare_digest(
        report_hash(report).encode(), proved_hash.encode()
    ):
        return "refuse: text"
    try:
        data = json.loads(report)
        saved = challenges.pop(data["challenge"], None)
        states = {(r["threat"], r["state"]) for r in data["results"]}
        # With unknownIsThreat in the app, a slow honest phone gives isThreat with "unknown".
        threats = {r["threat"] for r in data["results"] if r["isThreat"] is not False and r["state"] != "unknown"}
        known_format = data["format"] == 1
    except (ValueError, KeyError, TypeError, RecursionError):
        return "refuse: text"
    if not known_format:
        return "refuse: format"
    if saved is None:
        return "refuse: challenge"
    if saved[:2] != (user, action):
        return "refuse: user or action"
    if (time.time() if now is None else now) > saved[2]:
        return "refuse: old challenge"
    if app_version < LOWEST_APP_VERSION:
        return "refuse: old app version"
    if EXPECTED - {threat for threat, _ in states}:
        return "refuse: missing check"
    if EXPECTED & threats:
        return "refuse: threat"
    # "detected" is here only with weak reasons, which an honest user can have too.
    # "unknown" and "notSupported" are no attack, but they are not good either.
    if any(threat in EXPECTED and state not in ("clean", "detected") for threat, state in states):
        return "ask_more: no answer"
    # An honest user can have some threats, for example a VPN.
    if threats:
        return "ask_more: other threat"
    return "ok"


# Fixed test values.
NOW = 1798761600  # 2027-01-01T00:00:00Z
CHALLENGE = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
REPORT = b'{"format":1,"challenge":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8","time":"2027-01-01T00:00:00.000Z","results":[{"threat":"hooks","state":"clean","isThreat":false,"reasons":[]},{"threat":"appIntegrity","state":"clean","isThreat":false,"reasons":[]}]}'
REPORT_HASH = "43408269928018142ab2d87051dd314f1803bcedc1862197606b1adecc86c18f"


def test():
    def answer(report=REPORT, proved=None, user="user-1", action="pay-7", version=42, later=0, keep=False):
        if not keep:
            challenges.clear()
            challenges[CHALLENGE] = ("user-1", "pay-7", NOW + CHALLENGE_SECONDS)
        return check_report(user, action, report, proved or report_hash(report), version, NOW + later)

    def expect(wanted, got):
        if got != wanted:
            raise SystemExit(f"wanted {wanted!r}, got {got!r}")

    hooks = b'"hooks","state":"clean","isThreat":false,"reasons":[]'
    app = b',{"threat":"appIntegrity","state":"clean","isThreat":false,"reasons":[]}'

    def changed(old, new):
        assert old in REPORT
        return REPORT.replace(old, new)

    expect(REPORT_HASH, report_hash(REPORT))
    expect("ok", answer(proved=REPORT_HASH))
    expect("refuse: challenge", answer(keep=True))  # a replay
    expect("refuse: old challenge", answer(later=CHALLENGE_SECONDS + 1))
    expect("refuse: text", answer(changed(b"T00:", b"T01:"), proved=REPORT_HASH))
    expect("refuse: user or action", answer(user="user-2"))
    expect("refuse: user or action", answer(action="pay-8"))
    expect("refuse: challenge", answer(changed(b"AAEC", b"BAEC")))
    expect("refuse: missing check", answer(changed(app, b"")))
    expect("refuse: old app version", answer(version=41))
    expect("refuse: format", answer(changed(b'"format":1', b'"format":2')))
    expect("refuse: text", answer(b"[]"))
    expect("refuse: text", answer(b"no JSON"))
    expect("refuse: threat", answer(changed(hooks, b'"hooks","state":"detected","isThreat":true,"reasons":["frida_thread"]')))
    # The same check two times must not hide the threat.
    expect("refuse: threat", answer(changed(app, app + b',{"threat":"hooks","state":"clean","isThreat":true}')))
    expect("ok", answer(changed(hooks, b'"hooks","state":"detected","isThreat":false,"reasons":["loose_library"]')))
    # An honest user can have a VPN, and a slow phone gives unknown also with unknownIsThreat.
    vpn = b',{"threat":"systemVPN","state":"detected","isThreat":true,"reasons":["vpn_transport"]}'
    expect("ask_more: other threat", answer(changed(app, app + vpn)))
    slow = b'"hooks","state":"unknown","isThreat":true,"reasons":["scan_timeout"]'
    expect("ask_more: no answer", answer(changed(hooks, slow)))
    # The same check two times must not hide the unknown.
    expect("ask_more: no answer", answer(changed(b'{"threat":' + hooks, b'{"threat":' + slow + b'},{"threat":' + hooks)))
    for state in (b"unknown", b"notSupported", b"a_new_state"):
        text = changed(hooks, b'"hooks","state":"' + state + b'","isThreat":false,"reasons":["scan_timeout"]')
        expect("ask_more: no answer", answer(text))

    challenges.clear()
    first, second = new_challenge("user-1", "pay-7", NOW), new_challenge("user-1", "pay-7", NOW)
    assert first != second and challenges[first] == ("user-1", "pay-7", NOW + CHALLENGE_SECONDS)


if __name__ == "__main__":
    test()
    print("ok")
