"""End-to-end test in real Chrome, using a CDP virtual FIDO2 authenticator.

Covers: passkey registration, document signing and receipt download, TOTP
enrolment, audit-chain check, usernameless passkey sign-in, TOTP fallback
sign-in, session restore via refresh token, and public verification of an
original and a tampered file.

Usage: python e2e/browser_e2e.py [base_url]
"""

import os
import pathlib
import sys
import time

import pyotp
from playwright.sync_api import expect, sync_playwright

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://localhost:5173/"
CHROME = os.getenv("CHROME_PATH", "/usr/bin/google-chrome")
WORK = pathlib.Path(__file__).with_name("artifacts")
OUT = pathlib.Path(__file__).with_name("shots")
WORK.mkdir(exist_ok=True)
OUT.mkdir(exist_ok=True)
doc = WORK / "offer-letter.txt"
doc.write_text("Offer letter: Software Engineer.\n")
bad = WORK / "offer-letter-edited.txt"
bad.write_text("Offer letter: Chief Architect.\n")
USERNAME = f"gokul{int(time.time()) % 100000}"



def shot(page, name):
    page.screenshot(path=str(OUT / f"{name}.png"), full_page=True)


with sync_playwright() as p:
    browser = p.chromium.launch(executable_path=CHROME, args=["--no-sandbox"])
    ctx = browser.new_context(viewport={"width": 1280, "height": 860}, accept_downloads=True)
    page = ctx.new_page()
    errors = []
    page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
    cdp = ctx.new_cdp_session(page)
    cdp.send("WebAuthn.enable")
    auth = cdp.send("WebAuthn.addVirtualAuthenticator", {"options": {
        "protocol": "ctap2", "transport": "internal", "hasResidentKey": True,
        "hasUserVerification": True, "isUserVerified": True, "automaticPresenceSimulation": True}})

    page.goto(BASE); shot(page, "01-home")
    page.goto(BASE + "#/register")
    page.get_by_label("Username").fill(USERNAME)
    page.get_by_label("Display name").fill("Gokul Kumar")
    page.get_by_role("button", name="Create passkey").click()
    expect(page.get_by_text("Welcome, Gokul Kumar")).to_be_visible(timeout=15000)
    creds = cdp.send("WebAuthn.getCredentials", {"authenticatorId": auth["authenticatorId"]})["credentials"]
    print("passkeys on virtual authenticator:", len(creds), "resident:", creds[0]["isResidentCredential"])

    page.locator("input[type=file]").set_input_files(str(doc))
    page.get_by_role("button", name="Sign with my key").click()
    expect(page.get_by_text("Signed.")).to_be_visible(); shot(page, "02-signed")
    with page.expect_download() as dl:
        page.get_by_role("button", name="Download receipt (.json)").click()
    receipt = WORK / "receipt.json"; dl.value.save_as(receipt)
    print("receipt saved:", receipt.stat().st_size, "bytes")

    page.get_by_role("tab", name="My signatures").click()
    expect(page.get_by_role("cell", name="offer-letter.txt")).to_be_visible()

    page.get_by_role("tab", name="Security").click()
    page.get_by_role("button", name="Set up authenticator app").click()
    secret = page.locator(".totp code").inner_text()
    totp = pyotp.TOTP(secret)
    page.get_by_label("Enter the 6-digit code").fill(totp.now())
    shot(page, "03-totp")
    page.get_by_role("button", name="Confirm").click()
    expect(page.get_by_text("Enabled as a recovery sign-in method.")).to_be_visible()

    page.get_by_role("tab", name="Audit trail").click()
    expect(page.get_by_text("Chain intact")).to_be_visible(); shot(page, "04-audit")

    # Usernameless passkey sign-in
    page.get_by_role("button", name="Sign out").click()
    page.goto(BASE + "#/login")
    page.get_by_role("button", name="Sign in with passkey").click()
    expect(page.get_by_text("Welcome, Gokul Kumar")).to_be_visible(timeout=15000)
    print("passkey sign-in OK")

    # TOTP fallback sign-in (next time step, since the current one was consumed)
    page.get_by_role("button", name="Sign out").click()
    page.goto(BASE + "#/login")
    page.get_by_role("button", name="Lost your device? Use your authenticator app code").click()
    page.get_by_label("Username").fill(USERNAME)
    page.get_by_label("Authenticator code").fill(totp.at(time.time() + 30))
    page.get_by_role("button", name="Sign in with code").click()
    expect(page.get_by_text("Welcome, Gokul Kumar")).to_be_visible(timeout=15000)
    print("TOTP fallback sign-in OK")

    # Reload keeps the session (refresh token rotation)
    page.reload()
    expect(page.get_by_text("Welcome, Gokul Kumar")).to_be_visible(timeout=15000)
    print("session restored after reload")

    # Public verification
    page.goto(BASE + "#/verify")
    page.get_by_label("Document").set_input_files(str(doc))
    page.get_by_label("Receipt (.json, optional)").set_input_files(str(receipt))
    page.get_by_role("button", name="Verify").click()
    expect(page.get_by_text("Server check: Authentic.")).to_be_visible()
    expect(page.get_by_text("the signature is valid and the file matches")).to_be_visible()
    shot(page, "05-verify-ok")

    page.get_by_label("Document").set_input_files(str(bad))
    page.get_by_role("button", name="Verify").click()
    expect(page.get_by_text("Server check: Tampered.")).to_be_visible()
    expect(page.get_by_text("different from the one that was signed")).to_be_visible()
    shot(page, "06-verify-tampered")

    console_errors = [e for e in errors if "favicon" not in e]
    print("console errors:", console_errors)
    browser.close()
    if console_errors:
        sys.exit("unexpected console errors")
print("E2E PASSED")
