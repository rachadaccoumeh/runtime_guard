"""A server check for the signature of RuntimeGuard.deviceKey(). See server.md.

Python 3.9 or later, with the package "cryptography". Tested with 46.0.3. Run this file to
test it: python3 device_key.py
The values at the end are fixed, and a browser made the signature. So a server in another
language can use the same tests.
"""

import base64
import hashlib
import secrets
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

CHALLENGE_SECONDS = 120

# shortcut: the memory of one process. In production use a database that reads and
# deletes a challenge in one step, or two requests can use it at the same time.
sessions = {}
challenges = {}


def read_public_key(jwk):
    """Throws ValueError when the text is no P-256 key."""
    if not isinstance(jwk, dict) or jwk.get("kty") != "EC" or jwk.get("crv") != "P-256":
        raise ValueError("no P-256 key")
    if not all(isinstance(jwk.get(name), str) and len(jwk[name]) == 43 for name in ("x", "y")):
        raise ValueError("no P-256 key")
    x, y = (int.from_bytes(base64.urlsafe_b64decode(jwk[name] + "="), "big") for name in ("x", "y"))
    # It also refuses a point that is not on the curve.
    return ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()


def sign_in(user, jwk=None):
    """Call it only in the request where you checked the password or the passkey.

    A key that comes later can be the one of a thief with a copied session. None: the browser
    of an honest user can have no key.
    """
    session = secrets.token_urlsafe(32)
    sessions[session] = (user, None if jwk is None else read_public_key(jwk))
    return session


def new_challenge(session, action, now=None):
    """Call it when the signed-in user starts the action."""
    challenge = secrets.token_urlsafe(32)
    end = (time.time() if now is None else now) + CHALLENGE_SECONDS
    challenges[challenge] = (session, action, end)
    return challenge


def bytes_to_sign(challenge, user, action, body):
    """The server makes these bytes from its own values. The app does the same."""
    values = ["device-key-1", challenge, user, action, hashlib.sha256(body).hexdigest()]
    if any("\n" in value for value in values):
        raise ValueError("a line break in a value")
    return "\n".join(values).encode()


def check_request(session, action, body, challenge, signature, now=None):
    """Gives "ok", "ask_more: ..." or "refuse: ...".

    session:   from the cookie of the request.
    action:    what this address of your server does, not a text from the request.
    body:      the bytes that the server received, not changed and not read before.
    signature: the 64 bytes that sign() gave. None: the request has no signature.
    """
    if session not in sessions:
        return "refuse: session"
    user, key = sessions[session]
    saved = challenges.pop(challenge, None)
    if saved is None:
        return "refuse: challenge"
    if saved[:2] != (session, action):
        return "refuse: session or action"
    if (time.time() if now is None else now) > saved[2]:
        return "refuse: old challenge"
    if key is None:
        return "ask_more: no key"
    if signature is None or len(signature) != 64:
        return "refuse: signature"
    numbers = (int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big"))
    try:
        key.verify(encode_dss_signature(*numbers), bytes_to_sign(challenge, user, action, body), ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        return "refuse: signature"
    return "ok"


# Fixed test values. The package made the key and the signature in a Chromium browser.
NOW = 1798761600  # 2027-01-01T00:00:00Z
CHALLENGE = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
BODY = b'{"to":"account 7","amount":"20.00 USD"}'
SIGNED = b"device-key-1\nAAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8\nuser-1\npay-7\n7123b24a7bc9fc869a34e4350d3065b2cccbdef68480c9b33994da43232e189b"
KEY = {"kty": "EC", "crv": "P-256", "x": "d2uhvDT1P5VoR50HPMOdRZ47mNdlI4Kaifi_Gl3uW-U", "y": "sPS_0_GV6FmVZssy9xx3G-w5M5afArj-sF9ffy5oS2I"}
OTHER_KEY = {"kty": "EC", "crv": "P-256", "x": "qHx3tWNqFnBmlVaRGIVevf8rqo-bqLajTdjBACZRwfs", "y": "iM1tE3CNxFzvTmK06F4Cg2_Z7bjd_mipYiIwCCnVnkQ"}
SIGNATURE = base64.urlsafe_b64decode("0xe5atThD9W1amJrOJ1Qy3xwySYrX4OsaJirjXmcl8y31K3o1PiYNxlGWtukN_Uq3qYHNtaOMS2Gy5z-jlq24g==")


def test():
    def answer(user="user-1", jwk=KEY, started="pay-7", action="pay-7", body=BODY, signature=SIGNATURE, later=0):
        """One request with a good session and a good challenge. The arguments change one part."""
        session = sign_in(user, jwk)
        challenges[CHALLENGE] = (session, started, NOW + CHALLENGE_SECONDS)
        return check_request(session, action, body, CHALLENGE, signature, NOW + later)

    def expect(wanted, got):
        if got != wanted:
            raise SystemExit(f"wanted {wanted!r}, got {got!r}")

    expect(SIGNED, bytes_to_sign(CHALLENGE, "user-1", "pay-7", BODY))
    expect("ok", answer())

    # An old request again.
    session = sign_in("user-1", KEY)
    challenges[CHALLENGE] = (session, "pay-7", NOW + CHALLENGE_SECONDS)
    expect("ok", check_request(session, "pay-7", BODY, CHALLENGE, SIGNATURE, NOW))
    expect("refuse: challenge", check_request(session, "pay-7", BODY, CHALLENGE, SIGNATURE, NOW))
    # Also with a new challenge: the signature has the old one.
    fresh = new_challenge(session, "pay-7", NOW)
    expect("refuse: signature", check_request(session, "pay-7", BODY, fresh, SIGNATURE, NOW))
    expect("refuse: old challenge", answer(later=CHALLENGE_SECONDS + 1))

    # Another action: with the challenge of the first one, and with a challenge of its own.
    expect("refuse: session or action", answer(action="pay-8"))
    expect("refuse: signature", answer(started="pay-8", action="pay-8"))

    # Changed bytes.
    expect("refuse: signature", answer(body=BODY.replace(b"20.00", b"90.00")))
    expect("refuse: signature", answer(body=BODY + b" "))
    expect("refuse: signature", answer(signature=SIGNATURE[:-1] + b"\0"))
    for signature in (None, b"", SIGNATURE[:-1], SIGNATURE + b"\0", bytes(64), b"\xff" * 64):
        expect("refuse: signature", answer(signature=signature))

    # Another account: with its own key, and in a browser that uses one key for two accounts.
    expect("refuse: signature", answer(user="user-2", jwk=OTHER_KEY))
    expect("refuse: signature", answer(user="user-2"))
    # The challenge of another session.
    challenges[CHALLENGE] = (session, "pay-7", NOW + CHALLENGE_SECONDS)
    expect("refuse: session or action", check_request(sign_in("user-1", KEY), "pay-7", BODY, CHALLENGE, SIGNATURE, NOW))
    expect("refuse: session", check_request("unknown", "pay-7", BODY, CHALLENGE, SIGNATURE, NOW))

    # An honest browser with no key. A session that has a key cannot say this.
    expect("ask_more: no key", answer(jwk=None, signature=b""))

    off_the_curve = {**KEY, "y": KEY["x"]}
    for jwk in ({}, [], "text", {**KEY, "crv": "P-384"}, {**KEY, "x": "AA"}, {**KEY, "x": 1}, off_the_curve):
        try:
            sign_in("user-1", jwk)
        except ValueError:
            continue
        raise SystemExit(f"accepted {jwk!r}")
    try:
        bytes_to_sign(CHALLENGE, "user-1", "pay-7\nuser-2", BODY)
    except ValueError:
        return
    raise SystemExit("accepted a line break")


if __name__ == "__main__":
    test()
    print("ok")
