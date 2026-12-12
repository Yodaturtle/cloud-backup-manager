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
import urllib.parse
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


def keycloak_login(page, user, password="Test-Pass-1", session=False):
    """Signs in at Keycloak; with session=True an existing Keycloak session
    of the browser may skip the form."""
    if session:
        page.wait_for_load_state()
        if not page.url.startswith(KC):
            return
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


def add_mapping(page, text, option, role, subgroups=None):
    """Adds a mapping through the dialog: search, choose, permission."""
    page.get_by_role("button", name="+ Zuordnung hinzufügen").click()
    dlg = page.locator("dialog[open]")
    box = dlg.get_by_role("combobox", name="Gruppe oder Rolle")
    box.click()
    box.fill(text)
    page.locator(".sso-picker-list").get_by_role("button", name=option).first.click()
    if subgroups is not None:
        dlg.get_by_label("Untergruppen einschließen").set_checked(subgroups)
    dlg.get_by_label("Berechtigung").select_option(role)
    dlg.get_by_role("button", name="Speichern").click()
    expect(page.locator("dialog[open]")).to_have_count(0)


def kc_admin(method, path):
    """Calls the Keycloak admin API of the test realm."""
    data = urllib.parse.urlencode({"grant_type": "password", "client_id": "admin-cli", "username": "admin", "password": "admin"}).encode()
    token = json.load(urllib.request.urlopen(KC + "/realms/master/protocol/openid-connect/token", data))["access_token"]
    req = urllib.request.Request(KC + "/admin/realms/cbm-test" + path, method=method, headers={"Authorization": "Bearer " + token})
    urllib.request.urlopen(req).read()


def sso_action(page, name):
    """Runs an action of the settings toolbar, also from the "…" menu."""
    bar = page.locator("#settings-sso .action-bar")
    expect(bar).to_be_visible()
    page.wait_for_timeout(800)
    button = bar.get_by_role("button", name=name, exact=True)
    if button.count() and button.is_visible():
        button.click()
        return
    bar.locator(".menu .action-more").click()
    page.get_by_role("menuitem", name=name).click()


def save_sso(page):
    page.locator("#settings-sso").get_by_role("button", name="Speichern").first.click()
    confirm_step_up(page)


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
    page.get_by_label("Anbieter", exact=True).select_option("keycloak")
    page.get_by_label("Anzeigename").fill("Test-Konto")
    page.get_by_label("Server-Adresse").fill(KC)
    page.get_by_label("Realm", exact=True).fill("cbm-test")
    page.get_by_label("Client-ID").fill("cbm")
    page.get_by_label("Client-Secret").fill(realm["client_secret"])
    page.get_by_label("Beim Abmelden auch beim Anbieter abmelden").check()
    page.get_by_label("Verzeichnis auslesen").check()
    expect(page.locator(".provider-panel")).to_contain_text(BASE + "/auth/oidc/callback")
    # Before saving: groups and roles are read with the entered values.
    add_mapping(page, "backup-admin", "Client-Rolle backup-admin", "administrator")
    # Saving is not activating: the binding is saved inactive first.
    save_sso(page)
    expect(page.get_by_text("Gespeichert.").first).to_be_visible(timeout=10000)
    expect(page.locator(".tag", has_text="Gespeichert, nicht aktiv")).to_be_visible()
    page.get_by_role("button", name="Verbindung prüfen").click()
    expect(page.get_by_text("Verbindung geprüft")).to_be_visible(timeout=15000)
    expect(page.get_by_text("Client-Anmeldung gültig")).to_be_visible()
    shot(page, "40-sso-check")

    # Test sign-in in a new window: shows the result without signing in.
    shot(page, "40b-before-test")
    with page.expect_popup() as pop:
        page.get_by_role("button", name="Anmeldung testen").click()
    keycloak_login(pop.value, "alice")
    result = page.get_by_role("dialog", name="Ergebnis der Testanmeldung")
    expect(result).to_contain_text("Administrator", timeout=20000)
    expect(result).to_contain_text("Würde als alice angelegt")
    shot(page, "41-sso-test-result")
    result.get_by_role("button", name="Schließen").first.click()

    # With the directory: groups and roles from Keycloak in one list.
    add_mapping(page, "Company/IT", "Gruppe /Company/IT", "viewer", subgroups=True)
    page.get_by_role("button", name="+ Zuordnung hinzufügen").click()
    dlg = page.locator("dialog[open]")
    dlg.get_by_role("combobox", name="Gruppe oder Rolle").click()
    expect(page.locator(".sso-picker-list")).to_contain_text("Client-Rollen")
    expect(page.locator(".sso-picker-list")).to_contain_text("/Company/IT/Support")
    shot(page, "42-sso-picker")
    dlg.get_by_role("button", name="Abbrechen").click()
    add_mapping(page, "operator", "Client-Rolle backup-operator", "operator")
    page.get_by_label("Anbindung aktiv").check()
    save_sso(page)
    expect(page.get_by_text("Anbindung aktiv.").first).to_be_visible(timeout=15000)
    page.reload()
    expect(page.locator(".sso-rules tbody tr")).to_have_count(3)
    expect(page.locator(".sso-rules tbody")).to_contain_text("Verknüpft")
    expect(page.locator(".tag", has_text="Aktiv").first).to_be_visible()
    shot(page, "43-sso-settings")
    # Short confirmation window, so the re-authentication can be tested.
    page.goto(BASE + "/settings/authentication")
    page.get_by_label("Gültigkeit der Bestätigung (Minuten)").fill("1")
    page.get_by_role("button", name="Speichern").click()
    confirm_step_up(page)
    expect(page.get_by_text("Gespeichert.").first).to_be_visible(timeout=10000)

    # Sign-in with the identity provider.
    page.get_by_role("button", name="Abmelden").click()
    # The test sign-in left a Keycloak session in this browser.
    page.get_by_role("link", name="Mit Test-Konto anmelden").click()
    keycloak_login(page, "alice", session=True)
    # Back where the previous session ended.
    page.wait_for_url(BASE + "/settings/authentication", timeout=15000)
    expect(page.locator("aside")).to_contain_text("Alice Admin")
    page.goto(BASE + "/")
    shot(page, "44-sso-signed-in")

    # Re-authentication in a popup window keeps the unsaved form.
    page.goto(BASE + "/settings/authentication")
    page.wait_for_timeout(65000)
    page.get_by_label("Gültigkeit der Bestätigung (Minuten)").fill("5")
    page.get_by_role("button", name="Speichern").click()
    dialog = page.get_by_role("dialog", name="Identität bestätigen")
    expect(dialog).to_contain_text("erneuten Anmeldung")
    shot(page, "45-sso-step-up")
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
    shot(page, "46-sso-users")

    # Logout also ends the Keycloak session.
    page.get_by_role("button", name="Abmelden").click()
    page.wait_for_url(BASE + "/logged-out", timeout=15000)
    expect(page.get_by_text("Sie wurden abgemeldet.")).to_be_visible()
    page.get_by_role("link", name="Erneut anmelden").click()
    page.get_by_role("link", name="Mit Test-Konto anmelden").click()
    keycloak_login(page, "carol")
    page.wait_for_url(re.compile(r"/login\?sso_error=SSO_NO_ACCESS"))
    expect(page.get_by_text("Kein Zugriff")).to_be_visible()
    expect(page.get_by_role("link", name="Mit Test-Konto anmelden")).to_be_visible()
    shot(page, "47-sso-no-access")

    # Automatic redirect; the local sign-in stays reachable.
    ctx2 = browser.new_context(viewport={"width": 1366, "height": 900}, locale="de-DE")
    admin = ctx2.new_page()
    local_login(admin)
    admin.goto(BASE + "/settings/sso")
    admin.get_by_label("Anmeldeverhalten").select_option("redirect")
    save_sso(admin)
    expect(admin.get_by_text("Gespeichert.").first).to_be_visible(timeout=10000)
    ctx3 = browser.new_context(viewport={"width": 1366, "height": 900}, locale="de-DE")
    fresh = ctx3.new_page()
    fresh.goto(BASE + "/jobs")
    keycloak_login(fresh, "bob")
    fresh.wait_for_url(BASE + "/jobs", timeout=15000)
    expect(fresh.get_by_role("heading", name="Backup")).to_be_visible()
    fresh.goto(BASE + "/login?local=1")

    # Pre-create accounts: dave has not signed in yet.
    admin.goto(BASE + "/settings/sso")
    sso_action(admin, "Benutzer vorab anlegen …")
    dlg = admin.get_by_role("dialog", name="Benutzer vorab anlegen")
    dlg.get_by_role("button", name="Vorschau laden").click()
    expect(dlg.get_by_role("row", name=re.compile("Dave Support"))).to_contain_text("Neu", timeout=20000)
    expect(dlg.get_by_role("row", name=re.compile("Alice Admin"))).to_contain_text("Bereits vorhanden")
    shot(admin, "48-sso-precreate")
    dlg.get_by_role("button", name="Anlegen (1)").click()
    confirm = admin.get_by_role("dialog", name="Konten anlegen")
    confirm.get_by_role("button", name="Anlegen (1)").click()
    confirm_step_up(admin)
    expect(admin.get_by_text("1 angelegt, 0 verknüpft.")).to_be_visible(timeout=15000)
    expect(dlg.get_by_role("row", name=re.compile("Dave Support"))).to_contain_text("Bereits vorhanden")
    dlg.get_by_role("button", name="Schließen").last.click()

    # Orphaned accounts: dave is deleted at the provider.
    kc_admin("DELETE", "/users/" + realm["users"]["dave"])
    sso_action(admin, "Verwaiste Konten prüfen …")
    dlg = admin.get_by_role("dialog", name="Verwaiste Konten")
    row = dlg.get_by_role("row", name=re.compile("Dave Support"))
    expect(row).to_contain_text("Im Verzeichnis gelöscht", timeout=20000)
    row.click()
    shot(admin, "49-sso-orphans")
    dlg.get_by_role("button", name="Löschen (1)").click()
    confirm = admin.get_by_role("dialog", name="Konten löschen")
    confirm.get_by_role("button", name="Löschen (1)").click()
    confirm_step_up(admin)
    expect(dlg.get_by_text("Keine verwaisten Konten.")).to_be_visible(timeout=15000)
    browser.close()

errors = [e for e in errors if not re.search(r"status of 4\d\d", e)]
assert not errors, f"browser console errors: {errors}"
print("SSO E2E OK")
