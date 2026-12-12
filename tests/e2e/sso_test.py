"""Browser test of single sign-on against a real Keycloak.

Runs after smoke_test.py on the same instance (local administrator
"admin"). Needs CBM_KEYCLOAK_URL (admin/admin in the master realm); the test
realm is recreated with keycloak_realm.py.
"""
import json
import os
import re
import subprocess
import sys

from playwright.sync_api import expect, sync_playwright

BASE = os.environ.get("CBM_E2E_BASE", "http://localhost:18080")
KC = os.environ["CBM_KEYCLOAK_URL"]
SHOTS = os.environ.get("CBM_E2E_SHOTS", "/tmp/cbm-shots")
PASSWORD = "correct horse battery"
os.makedirs(SHOTS, exist_ok=True)
# A fresh instance is set up here; after smoke_test.py it already is.
import urllib.request
status = json.load(urllib.request.urlopen(BASE + "/api/v1/setup/status"))
if not status["initialized"]:
    req = urllib.request.Request(BASE + "/api/v1/setup", method="POST", headers={"Content-Type": "application/json", "X-CBM-Request": "1"},
                                 data=json.dumps({"username": "admin", "display_name": "Test Admin", "password": PASSWORD, "external_url": BASE,
                                                  "timezone": "Europe/Berlin", "language": "de", "repository_encryption": True}).encode())
    urllib.request.urlopen(req).read()
realm = json.loads(subprocess.check_output([sys.executable, os.path.join(os.path.dirname(__file__), "keycloak_realm.py"), KC, BASE]))
errors = []


def shot(page, name):
    page.screenshot(path=f"{SHOTS}/{name}.png", full_page=True)


def confirm_step_up(page):
    """Confirms the step-up dialog with the password if it appears."""
    dialog = page.get_by_role("dialog", name="Identität bestätigen")
    try:
        dialog.wait_for(timeout=3000)
    except Exception:
        return
    dialog.get_by_label("Passwort").fill(PASSWORD)
    dialog.get_by_role("button", name="Bestätigen").click()


def keycloak_login(page, user, password="Test-Pass-1"):
    page.wait_for_url(re.compile(re.escape(KC)))
    if page.locator("#username").count() and page.locator("#username").is_editable():
        page.fill("#username", user)
    page.fill("#password", password)
    page.click("#kc-login")


def local_login(page):
    page.goto(BASE + "/login?local=1")
    page.get_by_label("Benutzername").fill("admin")
    page.get_by_label("Passwort", exact=True).fill(PASSWORD)
    page.get_by_role("button", name="Mit Passwort anmelden").click()
    page.wait_for_url(BASE + "/")


def pick(page, row, text, option):
    """Chooses a group or role in the search field of a rule row."""
    box = page.locator(".sso-rule").nth(row).get_by_role("combobox", name="Gruppe oder Rolle")
    box.click()
    box.fill(text)
    page.locator(".sso-picker-list").get_by_role("button", name=option).first.click()


with sync_playwright() as p:
    browser = p.chromium.launch()
    ctx = browser.new_context(viewport={"width": 1366, "height": 900}, locale="de-DE")
    page = ctx.new_page()
    page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
    page.on("pageerror", lambda e: errors.append(str(e)))

    local_login(page)
    # smoke_test.py ends in English with the light theme.
    page.evaluate("""async () => {
      const s = await (await fetch('/api/v1/auth/session')).json();
      await fetch('/api/v1/account', {method: 'PATCH', headers: {'Content-Type': 'application/json', 'X-CBM-Request': '1', 'X-CSRF-Token': s.csrf_token},
        body: JSON.stringify({language: 'de', theme: 'system'})});
    }""")
    page.goto(BASE + "/settings/sso")
    expect(page.get_by_label("Issuer-URL")).to_be_visible()
    expect(page.locator(".sso-urls")).to_contain_text(BASE + "/api/v1/auth/oidc/callback")
    page.get_by_label("Anmeldung über OpenID Connect").check()
    page.get_by_label("Issuer-URL").fill(realm["issuer"])
    page.get_by_label("Client-ID").fill("cbm")
    page.get_by_label("Client-Secret").fill(realm["client_secret"])
    page.get_by_label("Beschriftung der Schaltfläche").fill("Mit Test-Konto anmelden")
    page.get_by_label("Gruppen und Rollen aus Keycloak lesen").check()
    page.get_by_role("button", name="Verbindung prüfen").click()
    expect(page.locator(".field-actions .alert")).to_contain_text("Gruppen und", timeout=15000)
    expect(page.locator(".field-actions .alert")).to_contain_text("Rollen gelesen.")
    # Before saving: groups and roles are read with the entered values.
    page.get_by_role("button", name="+ Berechtigung").click()
    pick(page, 0, "backup-admin", "Client-Rolle backup-admin")
    page.locator(".sso-rule").nth(0).locator("select").select_option("administrator")
    page.get_by_role("button", name="Speichern").click()
    confirm_step_up(page)
    expect(page.get_by_text("Gespeichert.").first).to_be_visible(timeout=10000)

    # With the directory: groups and roles from Keycloak in one list.
    page.reload()
    page.get_by_role("button", name="+ Berechtigung").click()
    pick(page, 1, "Company/IT", "Gruppe /Company/IT")
    page.locator(".sso-rule").nth(1).get_by_label("inkl. Untergruppen").check()
    page.get_by_role("button", name="+ Berechtigung").click()
    box = page.locator(".sso-rule").nth(2).get_by_role("combobox", name="Gruppe oder Rolle")
    box.click()
    expect(page.locator(".sso-picker-list")).to_contain_text("Client-Rollen")
    expect(page.locator(".sso-picker-list")).to_contain_text("/Company/IT/Support")
    shot(page, "40-sso-picker")
    pick(page, 2, "operator", "Client-Rolle backup-operator")
    page.locator(".sso-rule").nth(2).locator("select").select_option("operator")
    page.get_by_role("button", name="Speichern").click()
    confirm_step_up(page)
    expect(page.get_by_text("Gespeichert.").first).to_be_visible(timeout=10000)
    page.reload()
    expect(page.locator(".sso-rule")).to_have_count(3)
    shot(page, "41-sso-settings")
    # Short confirmation window, so the re-authentication can be tested.
    page.goto(BASE + "/settings/authentication")
    page.get_by_label("Gültigkeit der Bestätigung (Minuten)").fill("1")
    page.get_by_role("button", name="Speichern").click()
    confirm_step_up(page)
    expect(page.get_by_text("Gespeichert.").first).to_be_visible(timeout=10000)

    # Sign-in with the identity provider.
    page.get_by_role("button", name="Abmelden").click()
    page.get_by_role("link", name="Mit Test-Konto anmelden").click()
    keycloak_login(page, "alice")
    # Back where the previous session ended.
    page.wait_for_url(BASE + "/settings/authentication", timeout=15000)
    expect(page.locator("aside")).to_contain_text("Alice Admin")
    page.goto(BASE + "/")
    shot(page, "42-sso-signed-in")

    # Re-authentication in a popup window keeps the unsaved form.
    page.goto(BASE + "/settings/authentication")
    page.wait_for_timeout(65000)
    page.get_by_label("Gültigkeit der Bestätigung (Minuten)").fill("5")
    page.get_by_role("button", name="Speichern").click()
    dialog = page.get_by_role("dialog", name="Identität bestätigen")
    expect(dialog).to_contain_text("erneuten Anmeldung")
    shot(page, "43-sso-step-up")
    with page.expect_popup() as pop:
        dialog.get_by_role("button", name="Erneut anmelden").click()
    popup = pop.value
    keycloak_login(popup, "alice")
    expect(page.get_by_text("Gespeichert.").first).to_be_visible(timeout=15000)
    expect(dialog).to_have_count(0)

    # Own account: password and passkeys are managed by the provider.
    page.goto(BASE + "/account")
    expect(page.get_by_text("Dieses Konto meldet sich über Single Sign-on an.")).to_be_visible()
    expect(page.get_by_role("heading", name="Passwort ändern")).to_have_count(0)

    # Users: marked as SSO, role managed by the provider.
    page.goto(BASE + "/settings/users")
    row = page.get_by_role("row", name=re.compile("Alice Admin"))
    expect(row).to_contain_text("SSO")
    row.get_by_role("button", name="Bearbeiten").click()
    expect(page.locator("dialog[open]").get_by_label("Rolle")).to_be_disabled()
    page.locator("dialog[open]").get_by_role("button", name="Abbrechen").click()
    shot(page, "44-sso-users")

    # Logout also ends the Keycloak session.
    page.get_by_role("button", name="Abmelden").click()
    page.wait_for_url(BASE + "/login?logged_out=1", timeout=15000)
    expect(page.get_by_text("Sie wurden abgemeldet.")).to_be_visible()
    page.get_by_role("link", name="Mit Test-Konto anmelden").click()
    keycloak_login(page, "carol")
    page.wait_for_url(re.compile(r"/login\?sso_error=SSO_NO_ACCESS"))
    expect(page.get_by_text("Kein Zugriff")).to_be_visible()
    shot(page, "45-sso-no-access")

    # Automatic redirect; the local sign-in stays reachable.
    ctx2 = browser.new_context(viewport={"width": 1366, "height": 900}, locale="de-DE")
    admin = ctx2.new_page()
    local_login(admin)
    admin.goto(BASE + "/settings/sso")
    admin.get_by_label("Direkt zum Identity Provider weiterleiten").check()
    admin.get_by_role("button", name="Speichern").click()
    confirm_step_up(admin)
    expect(admin.get_by_text("Gespeichert.").first).to_be_visible(timeout=10000)
    ctx3 = browser.new_context(viewport={"width": 1366, "height": 900}, locale="de-DE")
    fresh = ctx3.new_page()
    fresh.goto(BASE + "/jobs")
    keycloak_login(fresh, "bob")
    fresh.wait_for_url(BASE + "/jobs", timeout=15000)
    expect(fresh.get_by_role("heading", name="Backup")).to_be_visible()
    fresh.goto(BASE + "/login?local=1")
    browser.close()

errors = [e for e in errors if not re.search(r"status of 4\d\d", e)]
assert not errors, f"browser console errors: {errors}"
print("SSO E2E OK")
