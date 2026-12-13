"""Browser smoke test for a FRESH installation (setup wizard not yet run).

Requirements: helper binaries built (scripts/build-helpers.sh) before the
server binary, Python Playwright with Chromium, a running server started with
APP_DEV_INSECURE_COOKIES=true on http://localhost:18080 (or CBM_E2E_BASE),
and the local test sshd from tests/integration/setup-local-sshd.sh.

    python3 tests/e2e/smoke_test.py

Screenshots are written to CBM_E2E_SHOTS (default /tmp/cbm-shots).
Set CBM_E2E_PPK to the PuTTY key created by the setup script
(/tmp/cbm-it/id_ed25519.ppk) to also test the PuTTY import.
"""
import os
import re
import time

from playwright.sync_api import expect, sync_playwright

BASE = os.environ.get("CBM_E2E_BASE", "http://localhost:18080")
PASSWORD = "correct horse battery"
SHOTS = os.environ.get("CBM_E2E_SHOTS", "/tmp/cbm-shots")
CHROME = os.environ.get("CBM_E2E_CHROME")  # optional explicit browser binary
os.makedirs(SHOTS, exist_ok=True)
errors = []

def fake_smtp():
    """Minimal SMTP server (one connection per message) for the test mail."""
    import socket
    import threading
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    state = {"port": srv.getsockname()[1], "data": []}

    def serve():
        while True:
            conn, _ = srv.accept()
            f = conn.makefile("rb")
            conn.sendall(b"220 fake\r\n")
            data, in_data = [], False
            for raw in f:
                line = raw.decode("utf-8", "replace")
                if in_data:
                    if line == ".\r\n":
                        in_data = False
                        state["data"].append("".join(data))
                        conn.sendall(b"250 ok\r\n")
                    else:
                        data.append(line)
                    continue
                cmd = line.strip().upper()
                if cmd.startswith("EHLO"):
                    conn.sendall(b"250 fake\r\n")
                elif cmd == "DATA":
                    in_data = True
                    conn.sendall(b"354 go\r\n")
                elif cmd == "QUIT":
                    conn.sendall(b"221 bye\r\n")
                    break
                else:
                    conn.sendall(b"250 ok\r\n")
            conn.close()
    threading.Thread(target=serve, daemon=True).start()
    return state


def confirm_step_up(page):
    """Confirms the step-up dialog with the password if it appears."""
    dialog = page.get_by_role("dialog", name="Identität bestätigen")
    try:
        dialog.wait_for(timeout=3000)
    except Exception:
        return
    dialog.get_by_label("Passwort").fill(PASSWORD)
    dialog.get_by_role("button", name="Bestätigen").click()


def toolbar_action(page, name):
    """Clicks an action of the form toolbar, also from its "…" menu."""
    bar = page.locator(".form-toolbar .action-bar")
    # The bar settles after a layout change (e.g. a new window size).
    page.wait_for_timeout(500)
    btn = bar.get_by_role("button", name=name, exact=True)
    if btn.count() and btn.first.is_visible():
        btn.first.click()
    else:
        bar.locator("> .menu .action-more").click()
        page.locator(".menu-list [role=menuitem]", has_text=name).click()


def shot(page, name):
    page.screenshot(path=f"{SHOTS}/{name}.png", full_page=True)

with sync_playwright() as p:
    browser = p.chromium.launch(executable_path=CHROME) if CHROME else p.chromium.launch()
    ctx = browser.new_context(viewport={"width": 1280, "height": 860}, locale="de-DE")
    page = ctx.new_page()
    page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
    page.on("pageerror", lambda e: errors.append(str(e)))

    # Virtual authenticator for passkey tests.
    cdp = ctx.new_cdp_session(page)
    cdp.send("WebAuthn.enable")
    cdp.send("WebAuthn.addVirtualAuthenticator", {"options": {"protocol": "ctap2", "transport": "internal",
        "hasResidentKey": True, "hasUserVerification": True, "isUserVerified": True, "automaticPresenceSimulation": True}})

    page.goto(BASE)
    # The default language is English; the test runs in German.
    page.get_by_label("Language").select_option("de")
    expect(page.get_by_role("heading", name="Einrichtung")).to_be_visible()
    shot(page, "01-setup-language")
    page.get_by_role("button", name="Weiter").click()
    page.get_by_label("Benutzername").fill("admin")
    page.get_by_label("Anzeigename").fill("Test Admin")
    page.get_by_label("Passwort", exact=True).fill("correct horse battery")
    page.get_by_label("Passwort wiederholen").fill("correct horse battery")
    page.get_by_role("button", name="Weiter").click()
    page.get_by_label("Externe Adresse").fill(BASE)
    page.get_by_role("button", name="Weiter").click()
    shot(page, "02-setup-storage")
    page.get_by_role("button", name="Weiter").click()
    page.get_by_role("button", name="Weiter").click()
    shot(page, "03-setup-summary")
    page.get_by_role("button", name="Einrichtung abschließen").click()
    expect(page.get_by_text("Diese Codes werden nur jetzt angezeigt")).to_be_visible()
    codes = page.locator(".codes code").all_inner_texts()
    assert len(codes) == 10, codes
    shot(page, "04-recovery-codes")
    page.get_by_label("Ich habe die Codes sicher gespeichert.").check()
    page.get_by_role("button", name="Zur Übersicht").click()
    expect(page.get_by_role("heading", name="Übersicht")).to_be_visible()
    shot(page, "05-dashboard")

    # Register a passkey (fresh login counts as step-up).
    page.get_by_role("link", name=re.compile("Test Admin")).click()
    # Without a name the passkey gets a numbered one and can be renamed.
    page.get_by_role("button", name="Passkey hinzufügen").click()
    expect(page.get_by_text("Passkey hinzugefügt.")).to_be_visible()
    expect(page.locator(".passkey-name")).to_have_text("Passkey 1")
    page.get_by_role("button", name="Umbenennen").click()
    page.locator("dialog[open]").get_by_label("Bezeichnung").fill("Testschlüssel")
    page.locator("dialog[open]").get_by_role("button", name="Speichern").click()
    expect(page.locator(".passkey-name")).to_have_text("Testschlüssel")
    shot(page, "06-account")

    # Add server wizard against the local sshd.
    page.get_by_role("link", name="Server", exact=True).click()
    page.get_by_role("link", name="Server hinzufügen").first.click()
    page.get_by_label("Name", exact=True).fill("Testserver")
    page.get_by_label("Hostname oder IP-Adresse").fill("127.0.0.1")
    page.get_by_label("SSH-Port").fill("2222")
    page.get_by_role("button", name="Weiter").click()
    page.get_by_label("SSH-Benutzer").fill("cbmsudo")
    page.get_by_label("Passwort", exact=True).fill("sudo-Word-1")
    page.get_by_role("button", name="Speichern und Verbindung testen").click()
    expect(page.get_by_text("Host-Key bestätigen")).to_be_visible(timeout=20000)
    shot(page, "07-hostkey")
    page.get_by_label("Ich habe den Fingerabdruck verglichen, er stimmt überein.").check()
    page.get_by_role("button", name="Host-Key vertrauen").click()
    expect(page.get_by_text("Verbindung erfolgreich")).to_be_visible(timeout=20000)
    shot(page, "08-connected")
    page.get_by_role("button", name="Weiter").click()
    page.get_by_label(re.compile("sudo-Passwort von cbmsudo")).fill("sudo-Word-1")
    page.get_by_role("button", name="Adminrechte anfordern").click()
    page.get_by_role("button", name="Remote-Helper installieren").click()
    expect(page.get_by_text("Remote-Helper installiert").first).to_be_visible(timeout=90000)
    expect(page.get_by_text("Testübertragung")).to_be_visible()
    shot(page, "09-helper-installed")
    page.get_by_role("button", name="Fertig").click()
    expect(page.get_by_role("heading", name="Testserver")).to_be_visible()
    expect(page.locator(".status-strip").get_by_text("In Ordnung")).to_be_visible()
    expect(page.locator(".priv-inline")).to_be_visible()
    shot(page, "10-server-detail")
    page.get_by_role("tab", name="Remote-Helper").click()
    expect(page.locator(".helper-panel")).to_contain_text("Aktuell", timeout=15000)
    shot(page, "11-server-helper")
    # A running helper action shows in the server list, which updates by
    # itself when it is done.
    page.locator(".helper-panel").get_by_role("button", name="Neu installieren").click()
    page.locator("aside").get_by_role("link", name="Server").click()
    row = page.get_by_role("row", name=re.compile("Testserver"))
    expect(row).to_contain_text("Neuinstallation läuft", timeout=5000)
    shot(page, "11b-server-list-busy")
    expect(row).to_contain_text("In Ordnung", timeout=90000)
    expect(row).not_to_contain_text("läuft")
    # Central check of all servers.
    page.get_by_role("button", name="Alle prüfen").click()
    expect(page.get_by_text("Prüfung für 1 Server gestartet.")).to_be_visible()
    expect(row).to_contain_text("In Ordnung", timeout=30000)
    expect(row).not_to_contain_text("läuft", timeout=30000)
    expect(page.get_by_role("button", name="Alle prüfen")).to_be_enabled()
    row.click()
    expect(page.get_by_role("heading", name="Testserver")).to_be_visible()

    # Backup job: file browser, wizard, run now, restore point.
    data = "/srv/cbm-e2e-data"
    os.makedirs(data + "/conf", exist_ok=True)
    with open(data + "/conf/app.env", "w") as f:
        f.write("KEY=value\n")
    with open(data + "/notes.txt", "w") as f:
        f.write("hello\n" * 1000)
    os.chmod(data + "/conf", 0o700)
    page.get_by_role("link", name="Backup-Job anlegen").click()
    page.get_by_label("Name").fill("E2E Job")
    page.get_by_role("button", name="Weiter").click()
    page.get_by_label("Pfad", exact=True).fill(data)
    page.get_by_role("button", name="Öffnen").click()
    expect(page.get_by_role("button", name="conf")).to_be_visible(timeout=20000)
    shot(page, "12-file-browser")
    # Checkboxes act on the job directly; the folder appears as a manual
    # directory source.
    page.get_by_label(re.compile("Diesen Ordner vollständig sichern")).check()
    expect(page.locator(".sources-selected")).to_contain_text("Verzeichnis " + data)
    page.get_by_role("button", name="↑ Übergeordneter Ordner").click()
    expect(page.get_by_role("checkbox", name="cbm-e2e-data")).to_be_checked()
    page.get_by_role("button", name="← Zurück").click()
    expect(page.get_by_role("button", name="conf")).to_be_visible()
    expect(page.locator("tr", has_text="conf").get_by_text("enthalten")).to_be_visible()
    page.get_by_role("button", name="Weiter").click()
    expect(page.get_by_text("Nächste Ausführungen")).to_be_visible(timeout=10000)
    page.get_by_role("button", name="Weiter").click()
    page.get_by_role("button", name="Weiter").click()
    expect(page.get_by_role("button", name="Backup-Job anlegen")).to_be_enabled(timeout=10000)
    shot(page, "13-job-review")
    page.get_by_role("button", name="Backup-Job anlegen").click()
    expect(page.get_by_role("heading", name="E2E Job")).to_be_visible(timeout=20000)
    page.get_by_role("button", name="Jetzt sichern").click()
    page.get_by_label("Notiz").fill("E2E")
    page.get_by_role("button", name="Starten").click()
    expect(page.locator(".timeline")).to_contain_text("Abgeschlossen", timeout=90000)
    expect(page.locator(".timeline")).to_contain_text("Wiederherstellungspunkt gespeichert")
    shot(page, "14-run-detail")
    page.get_by_role("link", name="E2E Job").first.click()
    page.get_by_role("tab", name=re.compile("Wiederherstellungspunkte")).click()
    expect(page.locator(".btype")).to_have_text("Full Backup")
    expect(page.locator("th", has_text="Gespeicherte Größe")).to_be_visible()
    expect(page.locator("th", has_text="Prüfung")).to_have_count(0)
    shot(page, "15-restore-points")
    page.get_by_role("link", name="Backup", exact=True).click()
    expect(page.get_by_role("link", name="E2E Job")).to_be_visible()
    expect(page.locator("th.num", has_text="Wiederherstellungspunkte")).to_be_visible()
    shot(page, "16-jobs")
    # Second (incremental) run after a change, then restore point views.
    with open(data + "/notes.txt", "a") as f:
        f.write("changed\n")
    page.get_by_role("link", name="E2E Job").click()
    page.get_by_role("button", name="Jetzt sichern").click()
    page.get_by_role("button", name="Starten").click()
    expect(page.locator(".timeline")).to_contain_text("Abgeschlossen", timeout=90000)
    page.get_by_role("link", name="E2E Job").first.click()
    page.get_by_role("tab", name=re.compile("Wiederherstellungspunkte")).click()
    expect(page.locator(".btype").first).to_have_text("Incremental")
    expect(page.locator(".btype").nth(1)).to_have_text("Full Backup")
    # Keep a point permanently and release it again.
    page.get_by_role("switch").nth(1).click()
    expect(page.get_by_text("Wiederherstellungspunkt wird dauerhaft gespeichert.")).to_be_visible()
    expect(page.get_by_role("switch").nth(1)).to_be_checked()
    page.get_by_role("switch").nth(1).click()
    expect(page.get_by_role("switch").nth(1)).not_to_be_checked()
    page.get_by_role("tab", name=re.compile("Verlauf")).click()
    expect(page.locator("th", has_text="Neue/geänderte Dateien")).to_be_visible()
    expect(page.locator("thead th").nth(1)).to_have_text("Dauer")
    page.get_by_role("tab", name=re.compile("Quellen")).click()
    expect(page.locator(".src-groups")).to_contain_text("Verzeichnis")
    shot(page, "15b-job-sources")
    # Restore points directly in the job overview.
    page.get_by_role("link", name="Backup", exact=True).click()
    page.get_by_role("button", name="Wiederherstellungspunkte von E2E Job anzeigen").click()
    expect(page.locator(".accordion-row .btype").first).to_have_text("Incremental")
    shot(page, "16b-jobs-accordion")
    page.get_by_role("link", name="E2E Job").click()
    page.locator("table a[href^='/restore-points/']").first.click()
    page.get_by_role("tab", name="Dateien").click()
    # Folder tree from "/": /srv itself was not backed up and is marked.
    expect(page.locator(".tree-virtual", has_text="srv")).to_contain_text("nicht gesichert")
    page.locator(".files-tree .link-button", has_text="srv").click()
    page.locator(".files-tree .link-button", has_text="cbm-e2e-data").click()
    expect(page.get_by_text("notes.txt")).to_be_visible()
    shot(page, "17-point-files")
    # Flat list of all files, sortable by size.
    page.locator(".files-head label", has_text="Alle Dateien").click()
    expect(page.locator(".file-path", has_text=data + "/notes.txt")).to_be_visible()
    page.get_by_role("button", name="Größe").click()
    expect(page.locator("th[aria-sort='descending']")).to_contain_text("Größe")
    # What this incremental point really added to the repository.
    page.get_by_role("tab", name="Neu gespeichert").click()
    expect(page.get_by_text("Neue Dateiinhalte")).to_be_visible()
    expect(page.locator(".file-path", has_text="notes.txt")).to_be_visible()
    shot(page, "17b-point-stored")
    page.get_by_role("tab", name="Vergleichen").click()
    expect(page.locator(".chips")).to_contain_text("Geändert 1")
    expect(page.locator("table")).to_contain_text(data + "/notes.txt")
    shot(page, "18-point-compare")
    page.get_by_role("button", name="Prüfen").click()
    page.get_by_role("tab", name="Übersicht").click()
    expect(page.locator(".page-header, header").get_by_text("Geprüft", exact=True).first).to_be_visible(timeout=30000)
    shot(page, "19-point-verified")
    page.get_by_role("link", name="Repository").click()
    expect(page.get_by_text("Tatsächlich gespeichert").first).to_be_visible()
    shot(page, "20-repository")
    page.goto(BASE + "/restore-points")
    expect(page.locator("table")).to_contain_text("E2E Job")
    shot(page, "21-points")

    # Restore to an alternate root, download archive, test restore.
    import shutil
    shutil.rmtree("/var/tmp/cbm-e2e-restore", ignore_errors=True)
    page.locator("table a[href^='/restore-points/']").first.click()
    page.wait_for_url(re.compile(r"/restore-points/[0-9a-f-]+$"))
    page.locator(".page-header").get_by_role("link", name="Wiederherstellen").click()
    page.get_by_role("button", name="Weiter").click()
    page.get_by_role("button", name="Weiter").click()
    page.get_by_label("Unter einem anderen Verzeichnis").check()
    page.get_by_label("Zielverzeichnis").fill("/var/tmp/cbm-e2e-restore")
    page.get_by_role("button", name="Weiter").click()
    page.get_by_role("button", name="Vorschau berechnen").click()
    expect(page.get_by_text("Neue Dateien")).to_be_visible(timeout=30000)
    shot(page, "26-restore-preview")
    page.get_by_role("button", name="Wiederherstellung starten").click()
    expect(page.locator(".timeline")).to_contain_text("Abgeschlossen", timeout=90000)
    assert os.path.exists("/var/tmp/cbm-e2e-restore/srv/cbm-e2e-data/notes.txt")
    shot(page, "27-restore-done")
    page.get_by_role("main").get_by_role("link", name="Wiederherstellungspunkt", exact=True).click()
    page.get_by_role("button", name="Herunterladen").click()
    page.get_by_role("button", name="Archiv erstellen").click()
    expect(page.get_by_role("link", name="Herunterladen")).to_be_visible(timeout=30000)
    with page.expect_download() as dl:
        page.get_by_role("link", name="Herunterladen").click()
    assert dl.value.suggested_filename.endswith(".tar.zst")
    shot(page, "28-downloads")
    page.goto(BASE + "/jobs")
    page.get_by_role("link", name="E2E Job").click()
    page.get_by_role("button", name="Test-Wiederherstellung").click()
    expect(page.locator(".timeline")).to_contain_text("Abgeschlossen", timeout=90000)
    expect(page.get_by_text("Testdaten entfernt")).to_be_visible()
    shot(page, "29-test-restore")
    shutil.rmtree("/var/tmp/cbm-e2e-restore", ignore_errors=True)

    # Notifications: test mail through a local fake SMTP server; recovery
    # guide and recovery bundle downloads.
    mails = fake_smtp()
    # Switch sections inside the settings (no reload): this crashed in
    # 0.17.0 because the form kept the previous section's values.
    page.goto(BASE + "/settings")
    expect(page.get_by_label("Anwendungsname")).to_be_visible()
    page.locator(".settings-layout [role=tablist]").get_by_role("tab", name="E-Mail").click()
    toolbar = page.locator(".form-toolbar")
    page.get_by_label("Betriebsmodus").select_option("simulation")
    page.get_by_label("Absenderadresse").fill("backup@example.org")
    page.get_by_label("Absendername").fill("Backup")
    page.get_by_label("Server", exact=True).fill("127.0.0.1")
    page.get_by_label("Port", exact=True).fill("1")
    page.get_by_label("Verschlüsselung").select_option("none")
    expect(page.get_by_text("Ohne Verschlüsselung werden Nachrichten")).to_be_visible()
    # Checking needs saved settings; the button is disabled while dirty.
    page.set_viewport_size({"width": 1700, "height": 900})
    expect(toolbar.get_by_role("button", name="Verbindung prüfen")).to_be_disabled()
    toolbar.get_by_role("button", name="Speichern").click()
    confirm_step_up(page)
    expect(page.locator(".toast", has_text="Gespeichert.").first).to_be_visible(timeout=10000)
    # A failure names its reason; live needs a successful check.
    toolbar_action(page, "Verbindung prüfen")
    expect(page.locator(".alert-error")).to_contain_text("Keine Verbindung zum Mailserver", timeout=30000)
    page.get_by_label("Port", exact=True).fill(str(mails["port"]))
    toolbar.get_by_role("button", name="Speichern").click()
    confirm_step_up(page)
    toolbar_action(page, "Verbindung prüfen")
    expect(page.get_by_text("Verbindung erfolgreich geprüft.")).to_be_visible(timeout=20000)
    expect(toolbar).to_contain_text("Verbindung geprüft am")
    page.get_by_label("Betriebsmodus").select_option("live")
    toolbar.get_by_role("button", name="Speichern").click()
    confirm_step_up(page)
    expect(toolbar.locator(".tag", has_text="Live")).to_be_visible(timeout=10000)
    # The test mail is sent only after an explicit confirmation.
    toolbar_action(page, "Testmail senden …")
    dlg = page.get_by_role("dialog", name="Testmail senden …")
    dlg.get_by_label("Empfänger").fill("ops@example.org")
    dlg.get_by_role("button", name="Senden").click()
    expect(page.get_by_text("Testmail gesendet.")).to_be_visible(timeout=20000)
    assert "Testnachricht" in mails["data"][-1] and "Auto-Submitted: auto-generated" in mails["data"][-1]
    page.set_viewport_size({"width": 1280, "height": 860})
    toolbar_action(page, "Mail-Log öffnen")
    log = page.get_by_role("dialog", name="Mail-Log")
    expect(log).to_contain_text("Gesendet")
    log.locator("tbody tr", has_text="ops@example.org").first.click()
    expect(page.get_by_role("dialog", name="Mail-Details")).to_contain_text("Message-ID")
    shot(page, "30b-mail-log")
    page.get_by_role("dialog", name="Mail-Details").get_by_role("button", name="Schließen").click()
    log.get_by_role("button", name="Schließen").click()
    # Microsoft 365 shows the setup checklist after saving; here only the fields.
    page.get_by_label("Versandart").select_option("m365_app")
    expect(page.get_by_label("Verzeichnis-ID (Mandant)")).to_be_visible()
    shot(page, "30a-mail-microsoft")
    toolbar.get_by_role("button", name="Verwerfen").click()
    shot(page, "30c-mail")
    page.locator(".settings-layout [role=tablist]").get_by_role("tab", name="Benachrichtigungen").click()
    page.get_by_label("E-Mail-Benachrichtigungen senden").check()
    page.get_by_label("Empfänger").fill("ops@example.org")
    page.locator(".form-toolbar").get_by_role("button", name="Speichern").click()
    confirm_step_up(page)
    expect(page.get_by_text("Gespeichert.").first).to_be_visible(timeout=10000)
    shot(page, "30-notifications")
    # Backup reports by e-mail: the test report is sent after a confirmation.
    page.locator(".settings-layout [role=tablist]").get_by_role("tab", name="Berichtsversand").click() \
        if page.locator(".settings-layout [role=tablist]").get_by_role("tab", name="Berichtsversand").is_visible() else page.goto(BASE + "/settings/report_mail")
    expect(page.get_by_label("Nach jedem Lauf")).to_be_visible()
    page.get_by_label("Empfänger").fill("reports@example.org\nlead@example.org")
    page.get_by_label("Nach jedem Lauf").select_option("problems")
    page.get_by_label("Zusammenfassung").select_option("weekly")
    page.get_by_label("Wochentag").select_option("5")
    page.locator(".form-toolbar").get_by_role("button", name="Speichern").click()
    confirm_step_up(page)
    expect(page.get_by_text("Gespeichert.").first).to_be_visible(timeout=10000)
    shot(page, "30d-report-mail")
    before = len(mails["data"])
    toolbar_action(page, "Testbericht senden …")
    page.get_by_role("dialog", name="Testbericht senden …").get_by_role("button", name="Senden").click()
    expect(page.get_by_text(re.compile("übergeben"))).to_be_visible(timeout=20000)
    for _ in range(100):
        if len(mails["data"]) >= before + 2:
            break
        time.sleep(0.2)
    sent = mails["data"][before:]
    assert len(sent) == 2 and all(("Backup-Bericht" in m or "Backup report" in m) and "text/html" in m for m in sent), sent
    page.goto(BASE + "/settings/system")
    with page.expect_download() as dl:
        page.get_by_role("button", name="Recovery-Bundle herunterladen").click()
        confirm_step_up(page)
    assert dl.value.suggested_filename.startswith("cloud-backup-manager-recovery-")
    page.goto(BASE + "/jobs")
    page.get_by_role("link", name="E2E Job").click()
    expect(page.get_by_text("an (AEAD, eigener Schlüssel je Job)")).to_be_visible()
    with page.expect_download() as dl:
        page.get_by_role("button", name="Wiederherstellungsleitfaden").click()
    assert dl.value.suggested_filename.endswith(".md")
    shot(page, "31-job-encrypted")
    # New full baseline (check and transfer everything again).
    page.get_by_role("button", name="Jetzt sichern").click()
    page.get_by_label("Art des Laufs").select_option("all")
    page.get_by_role("button", name="Starten").click()
    expect(page.locator(".timeline")).to_contain_text("Abgeschlossen", timeout=90000)
    expect(page.get_by_text(re.compile("alles neu prüfen und übertragen"))).to_be_visible()
    shot(page, "32-full-baseline")
    page.goto(BASE + "/repository")
    page.get_by_role("button", name="Bereinigen").first.click()
    expect(page.get_by_text(re.compile("Objekte entfernt"))).to_be_visible(timeout=15000)
    shot(page, "33-repository-gc")
    # Storage split: backup data vs. other data on the disk.
    expect(page.locator(".storage-legend")).to_contain_text("Backup-Daten")
    expect(page.locator(".storage-legend")).to_contain_text("Andere Daten auf dem Datenträger")
    # Progress bar: a large file and a bandwidth limit make the download
    # take a while.
    with open(data + "/big.bin", "wb") as f:
        f.write(os.urandom(24 << 20))
    page.goto(BASE + "/jobs")
    page.get_by_role("link", name="E2E Job").click()
    page.get_by_role("link", name="Bearbeiten").click()
    # Sections are directly reachable; "Next" in Options works.
    page.get_by_role("button", name="Optionen").click()
    page.get_by_label("Bandbreitenlimit (MB/s)").fill("3")
    page.get_by_role("button", name="Weiter").click()
    expect(page.get_by_role("button", name="Speichern")).to_be_enabled(timeout=10000)
    page.get_by_role("button", name="Speichern").click()
    expect(page.get_by_role("heading", name="E2E Job")).to_be_visible(timeout=20000)
    page.get_by_role("button", name="Jetzt sichern").click()
    page.get_by_role("button", name="Starten").click()
    expect(page.locator(".run-progress")).to_contain_text("Herunterladen", timeout=60000)
    expect(page.locator(".run-progress-pct")).to_contain_text("%")
    expect(page.locator(".run-progress-detail")).to_contain_text("von")
    shot(page, "34-run-progress")
    page.goto(BASE + "/")
    shot(page, "35-dashboard-progress")
    # Overview of all active admin rights instead of jumping to one server.
    page.locator(".priv-banner").get_by_role("button", name="Anzeigen").click()
    expect(page.get_by_role("dialog")).to_contain_text("Testserver")
    shot(page, "35b-admin-rights")
    page.get_by_role("dialog").get_by_role("button", name="Schließen").click()
    page.goto(BASE + "/jobs")
    page.get_by_role("link", name="E2E Job").click()
    expect(page.get_by_role("heading", name="E2E Job")).to_be_visible()
    expect(page.locator(".facts").first).to_contain_text("Letzter Lauf")
    expect(page.get_by_role("link", name="Laufenden Lauf anzeigen")).to_have_count(0, timeout=120000)
    # Delete a single restore point from the table; the others stay.
    rows = page.locator("tbody tr")
    expect(rows.nth(1)).to_be_visible()
    n = rows.count()
    rows.nth(1).get_by_role("button", name="Löschen").click()
    expect(page.get_by_role("dialog")).to_contain_text("bleiben vollständig wiederherstellbar")
    page.get_by_role("dialog").get_by_role("button", name="Löschen").click()
    try:
        expect(page.locator("tbody tr")).to_have_count(n - 1)
    except AssertionError:
        shot(page, "debug-delete")
        raise
    os.remove(data + "/big.bin")
    # Help bubbles in table headers are not cut off by the table.
    page.locator("th", has_text="Gespeicherte Größe").locator(".help-btn").hover()
    tip = page.locator("body > .help-tip")
    expect(tip).to_be_visible()
    box = tip.bounding_box()
    th = page.locator("th", has_text="Gespeicherte Größe").locator(".help-btn").bounding_box()
    vh = page.viewport_size["height"]
    assert box and th and box["y"] >= 0 and box["y"] + box["height"] <= vh, (box, th)
    assert box["y"] + box["height"] <= th["y"] + 1 or box["y"] >= th["y"] + th["height"] - 1, (box, th)
    shot(page, "20b-help-tip")
    page.mouse.move(0, 0)
    expect(tip).to_have_count(0)

    # Docker discovery (scripted fake Docker CLI when CBM_E2E_FAKE_DOCKER is
    # set), resource picker, consistency "stop compose project".
    if os.environ.get("CBM_E2E_FAKE_DOCKER"):
        page.get_by_role("link", name="Server", exact=True).click()
        page.get_by_role("link", name="Testserver").click()
        # With an active privileged session the tab scans on its own.
        page.get_by_role("tab", name="Docker").click()
        expect(page.locator(".docker")).to_contain_text("Compose-Stack webapp", timeout=20000)
        expect(page.get_by_role("button", name="Neu scannen")).to_be_enabled()
        docker_scanned = time.time()
        expect(page.locator(".dk-stack", has_text="webapp")).to_contain_text("2 von 2 Containern laufen")
        shot(page, "22-docker")
        page.get_by_role("link", name="Backup-Job anlegen").click()
        page.get_by_label("Name").fill("Webapp")
        page.get_by_role("button", name="Weiter").click()
        page.get_by_role("tab", name="Docker").click()
        # "Select everything", clear, then the whole stack with one click.
        page.get_by_role("button", name="Alles auswählen").click()
        expect(page.locator(".sources-selected")).to_contain_text("Compose-Stack queue")
        page.get_by_role("button", name="Auswahl aufheben").click()
        expect(page.locator(".sources-selected")).to_contain_text("Noch keine Quellen")
        page.get_by_role("checkbox", name="Stack webapp komplett auswählen").check()
        page.get_by_role("checkbox", name="Stack queue komplett auswählen").check()
        # The selection keeps the logical object.
        expect(page.locator(".sources-selected")).to_contain_text("Compose-Stack webapp")
        expect(page.locator(".sources-selected .src-group", has_text="webapp")).to_contain_text("vollständig")
        # Only one container of a stack: the stack shows a partial selection.
        page.locator(".tree-root > .tree-node", has_text="queue").locator(".tree-toggle").first.click()
        expect(page.locator(".tree-meta", has_text="ausgelassen")).to_be_visible()  # cache service
        page.get_by_role("checkbox", name="Container queue-worker auswählen").uncheck()
        stack_box = page.get_by_role("checkbox", name="Stack queue komplett auswählen")
        assert stack_box.evaluate("el => el.indeterminate"), "stack must show a partial selection"
        expect(page.locator(".sources-selected .src-group", has_text="queue")).to_contain_text("teilweise")
        page.get_by_role("checkbox", name="Container queue-worker auswählen").check()
        expect(stack_box).to_be_checked()
        # A stack selected as a whole follows its changes; removing a part
        # ends that, completing it again offers to follow.
        nc_follow = page.locator(".tree-root > .tree-node", has_text="webapp").locator(".tree-follow input").first
        expect(nc_follow).to_be_checked()
        unfollowed = page.locator(".alert", has_text="Vollständige Stacks ohne Nachführung")
        expect(unfollowed).to_contain_text("queue")
        unfollowed.get_by_role("button", name="Änderungen übernehmen").click()
        expect(unfollowed).to_have_count(0)
        expect(page.locator(".sources-selected .src-group", has_text="queue").locator(".src-follow input")).to_be_checked()
        page.locator(".tree-root > .tree-node", has_text="webapp").locator(".tree-toggle").first.click()
        shot(page, "23-docker-picker")
        page.locator(".sources-selected .src-toggle", has_text="webapp").click()
        expect(page.locator(".sources-selected .src-group-body")).to_contain_text("webapp_db")
        # Only the Dockerfile of a build, not the build context.
        expect(page.locator(".sources-selected .src-group-body")).to_contain_text("/srv/fixture/build/webapp/Dockerfile")
        shot(page, "23b-docker-selected")
        page.get_by_role("button", name="Weiter").click()
        page.get_by_label("Zeitplan").select_option("custom")
        page.get_by_label("Cron-Ausdruck").fill("15 3 * * 1-5")
        expect(page.get_by_text("Nächste Ausführungen")).to_be_visible(timeout=10000)
        page.get_by_role("button", name="Weiter").click()
        # Different behavior per stack.
        page.locator(".rule", has_text="webapp").locator(".segmented label", has_text="Ganzen Stack anhalten").click()
        worker_rule = page.locator(".rule", has_text="worker")
        worker_rule.locator(".segmented label", has_text="Einzelne Container anhalten").click()
        worker_rule.get_by_label("worker").check()
        expect(page.locator(".rule", has_text="webapp").locator(".segmented label.on")).to_have_text("Ganzen Stack anhalten")
        expect(worker_rule.locator(".segmented label.on")).to_have_text("Einzelne Container anhalten")
        # A database dump as command before/after the backup (no automatic
        # templates), assigned to the stack, with the dump backed up.
        dump = "/var/backups/cloud-backup-manager/webapp-db.sql"
        page.get_by_role("button", name="Befehl hinzufügen").click()
        page.get_by_label("Bezeichnung").fill("Datenbank-Dump")
        page.get_by_label("Gehört zu").select_option("stack:webapp")
        page.get_by_label("Befehl vor der Sicherung").fill("mkdir -p /var/backups/cloud-backup-manager && echo dump > " + dump)
        page.get_by_label("Befehl nach der Sicherung (optional)").fill("rm -f " + dump)
        page.get_by_label("Vom Befehl erzeugte Datei oder Ordner mitsichern").check()
        page.get_by_label("Datei oder Ordner", exact=True).fill(dump)
        page.get_by_role("button", name="Übernehmen").click()
        expect(page.locator(".command-list")).to_contain_text("Compose-Stack webapp")
        shot(page, "24-consistency")
        page.get_by_role("button", name="Weiter").click()
        page.get_by_role("button", name="Vorschau-Scan").click()
        try:
            expect(page.get_by_text(re.compile("Voraussichtlich .* Dateien"))).to_be_visible(timeout=30000)
        except AssertionError:
            shot(page, "debug-preview")
            raise
        shot(page, "24b-preview-scan")
        page.get_by_role("button", name="Backup-Job anlegen").click()
        expect(page.get_by_role("heading", name="Webapp")).to_be_visible(timeout=20000)
        page.get_by_role("button", name="Jetzt sichern").click()
        page.get_by_role("button", name="Starten").click()
        expect(page.locator(".timeline")).to_contain_text("Abgeschlossen", timeout=90000)
        expect(page.locator(".timeline")).to_contain_text("3 Container für die Sicherung angehalten, 3 wieder gestartet")
        expect(page.locator(".timeline")).to_contain_text("Erzeugt: Datenbank-Dump")
        assert not os.path.exists(dump), "after-command did not run"
        shot(page, "25-docker-run")
        page.get_by_role("link", name="Webapp").first.click()
        page.get_by_role("tab", name=re.compile("^Quellen")).click()
        expect(page.locator(".src-group", has_text="webapp")).to_contain_text("Folgt Änderungen")
        shot(page, "25b-followed-stack")
        # Restore a whole compose stack as a download (ZIP with the
        # original structure).
        ids = page.evaluate("""async () => {
          const jobs = (await (await fetch('/api/v1/jobs')).json()).items;
          const job = jobs.find((j) => j.name === 'Webapp');
          const pts = (await (await fetch('/api/v1/restore-points?job_id=' + job.id)).json()).items;
          return [job.id, pts[0].id];
        }""")
        page.goto(BASE + "/restore/new?point=" + ids[1])
        page.get_by_role("button", name="Weiter").click()
        page.get_by_label("Compose-Stacks").check()
        page.locator(".stack-item", has_text="webapp").get_by_role("checkbox").check()
        page.locator(".stack-item", has_text="webapp").locator("summary").click()
        expect(page.locator(".stack-item", has_text="webapp")).to_contain_text("compose.yml")
        shot(page, "25c-restore-stack")
        page.get_by_role("button", name="Weiter").click()
        page.get_by_label("Als Download bereitstellen").check()
        page.get_by_role("button", name="Weiter").click()
        page.get_by_role("button", name="Download erstellen").click()
        confirm_step_up(page)
        page.wait_for_url(re.compile(r"/restores\?tab=exports"), timeout=15000)
        row = page.locator("tbody tr", has_text="ausgewählte Pfade").first
        expect(row.get_by_role("link", name="Herunterladen")).to_be_visible(timeout=60000)
        shot(page, "25d-stack-download")
        with page.expect_download() as dl:
            row.get_by_role("link", name="Herunterladen").click()
        import zipfile
        zpath = os.path.join(SHOTS, "stack.zip")
        dl.value.save_as(zpath)
        names = zipfile.ZipFile(zpath).namelist()
        assert "rootfs/srv/fixture/stacks/webapp/compose.yml" in names, names[:20]
        page.goto(BASE + "/jobs/" + ids[0])
        # Opening the editor reads the Docker state anew (a scan younger
        # than a minute is kept), no "Rescan" needed.
        time.sleep(max(0, 62 - (time.time() - docker_scanned)))
        with page.expect_response(lambda r: r.url.endswith("/docker/scan") and r.request.method == "POST", timeout=30000) as scan_resp:
            page.get_by_role("link", name="Bearbeiten", exact=True).click()
        assert scan_resp.value.ok, scan_resp.value.status
        page.locator(".stepper-nav").get_by_role("button", name="Quellen").click()
        page.get_by_role("tab", name="Docker").click()
        expect(page.get_by_role("button", name="Neu scannen")).to_be_enabled()
        expect(page.locator(".docker-head")).to_contain_text("Gescannt")
        expect(page.locator(".sources-selected .docker-scanning")).to_have_count(0)

    # Second server with a PuTTY key loaded from a file (optional).
    ppk = os.environ.get("CBM_E2E_PPK")
    if ppk:
        page.get_by_role("link", name="Server", exact=True).click()
        page.get_by_role("link", name="Server hinzufügen").first.click()
        page.get_by_label("Name", exact=True).fill("PuTTY-Server")
        page.get_by_label("Hostname oder IP-Adresse").fill("127.0.0.1")
        page.get_by_label("SSH-Port").fill("2222")
        page.get_by_role("button", name="Weiter").click()
        page.get_by_label("SSH-Benutzer").fill("cbmkey")
        page.get_by_label("Anmeldung").select_option("ssh_key")
        with page.expect_file_chooser() as fc:
            page.get_by_role("button", name="Aus Datei laden").click()
        fc.value.set_files(ppk)
        expect(page.get_by_text("PuTTY-Schlüssel erkannt")).to_be_visible()
        page.get_by_label("Passphrase").fill("wrong")
        page.get_by_role("button", name="Speichern und Verbindung testen").click()
        expect(page.get_by_text("Die Passphrase ist falsch.")).to_be_visible()
        page.get_by_label("Passphrase").fill(os.environ.get("CBM_E2E_PPK_PASS", "key-phrase-1"))
        page.get_by_role("button", name="Speichern und Verbindung testen").click()
        page.get_by_label("Ich habe den Fingerabdruck verglichen, er stimmt überein.").check()
        page.get_by_role("button", name="Host-Key vertrauen").click()
        expect(page.get_by_text("Verbindung erfolgreich")).to_be_visible(timeout=20000)
        shot(page, "11b-putty-connected")

    # Activity and settings.
    page.get_by_role("link", name="Protokoll").click()
    expect(page.get_by_text("Adminrechte angefordert").first).to_be_visible()
    shot(page, "12-activity")
    page.get_by_role("link", name="Einstellungen").click()
    page.get_by_role("tab", name="Benutzer").click()
    page.get_by_role("button", name="Benutzer anlegen").click()
    dlg = page.locator("dialog[open]")
    dlg.get_by_label("Benutzername").fill("betrachter")
    dlg.get_by_label("Anzeigename").fill("Betrachter")
    dlg.get_by_label("Startpasswort").fill("viewer password 1")
    dlg.get_by_role("button", name="Speichern").click()
    expect(page.get_by_role("cell", name=re.compile("betrachter"))).to_be_visible()
    shot(page, "13-users")
    page.get_by_role("tab", name="System").click()
    page.get_by_role("button", name="Selbsttest starten").click()
    expect(page.locator(".checks")).to_be_visible()
    shot(page, "14-system")

    # Retention: every period can be permanent; values are live in the
    # privacy report.
    page.get_by_role("tab", name="Aufbewahrung").click()
    audit = page.locator(".period-field", has_text="Audit-Protokoll")
    expect(audit.locator("input[type=number]")).to_have_value("365")
    audit.get_by_label("Dauerhaft").check()
    expect(audit.locator("input[type=number]")).to_be_disabled()
    expect(page.locator(".unsaved-dot")).to_be_visible()
    page.locator(".form-toolbar").get_by_role("button", name="Speichern").click()
    confirm_step_up(page)
    expect(page.locator(".toast", has_text="Gespeichert.").first).to_be_visible()
    page.reload()
    expect(page.locator(".period-field", has_text="Audit-Protokoll").get_by_label("Dauerhaft")).to_be_checked()
    page.get_by_role("button", name="Jetzt bereinigen").click()
    page.locator("dialog[open]").get_by_role("button", name="Jetzt bereinigen").click()
    confirm_step_up(page)
    expect(page.locator(".retention-status")).to_contain_text("Einträge entfernt")
    shot(page, "14b-retention")
    page.get_by_role("tab", name="DSGVO").click()
    expect(page.locator(".privacy-report")).to_contain_text("privacy-report/1")
    expect(page.locator("#privacy-audit_log")).to_contain_text("Dauerhaft (Einstellung: Einstellungen → Aufbewahrung → Audit-Protokoll).")
    expect(page.locator(".privacy-notices")).to_contain_text("Audit-Protokoll")
    with page.expect_download() as dl:
        page.get_by_role("button", name="Als Markdown exportieren").click()
    assert re.fullmatch(r"datenschutzbericht-cloud-backup-manager-\d{4}-\d{2}-\d{2}\.md", dl.value.suggested_filename), dl.value.suggested_filename
    shot(page, "14c-privacy")
    page.get_by_role("tab", name="Aufbewahrung").click()
    page.locator(".period-field", has_text="Audit-Protokoll").get_by_label("Dauerhaft").uncheck()
    page.locator(".form-toolbar").get_by_role("button", name="Speichern").click()
    confirm_step_up(page)
    expect(page.locator(".period-field", has_text="Audit-Protokoll").locator("input[type=number]")).to_have_value("365")

    # Narrow window: tabs move into "More", header buttons into "…".
    page.set_viewport_size({"width": 460, "height": 800})
    page.goto(BASE + "/jobs")
    page.locator("table tbody tr").first.click()
    bar = page.locator(".action-bar").first
    expect(bar.locator("> .menu .action-more")).to_be_visible()
    assert page.evaluate("() => [...document.querySelectorAll('.tabs, .action-bar')].every(e => e.offsetHeight < 60)")
    bar.locator("> .menu .action-more").click()
    expect(page.locator(".menu-list [role=menuitem].menu-danger")).to_have_text("Löschen")
    page.keyboard.press("Escape")
    page.set_viewport_size({"width": 1280, "height": 860})

    # Logout ends privileged sessions; passkey login.
    page.get_by_role("button", name="Abmelden").click()
    expect(page.get_by_role("button", name="Mit Passkey anmelden")).to_be_visible()
    shot(page, "15-login")
    page.get_by_role("button", name="Mit Passkey anmelden").click()
    expect(page.get_by_role("heading", name="Übersicht")).to_be_visible(timeout=10000)
    page.get_by_role("link", name="Server", exact=True).click()
    expect(page.get_by_text("Admin aktiv")).to_have_count(0)

    # Update all remote helpers: without admin rights each server asks
    # for them in the dialog.
    db_path = os.environ.get("CBM_E2E_DB")
    if db_path:
        import sqlite3
        con = sqlite3.connect(db_path, timeout=10)
        con.execute("UPDATE servers SET helper_status = 'update_available' WHERE helper_status = 'current'")
        con.execute("UPDATE servers SET helper_status = 'not_installed' WHERE helper_status <> 'update_available'")
        con.commit()
        n = con.execute("SELECT COUNT(*) FROM servers WHERE helper_status = 'update_available'").fetchone()[0]
        con.close()
        page.reload()
        bar = page.locator(".page-header .action-bar")
        expect(bar.locator(".action-measure button", has_text=f"Alle Helper aktualisieren ({n})")).to_have_count(1, timeout=20000)
        page.wait_for_timeout(500)
        button = bar.get_by_role("button", name=f"Alle Helper aktualisieren ({n})")
        if button.count() and button.is_visible():
            button.click()
        else:
            bar.locator(".menu .action-more").click()
            page.get_by_role("menuitem", name=f"Alle Helper aktualisieren ({n})").click()
        dlg = page.get_by_role("dialog", name="Remote-Helper aktualisieren")
        dlg.get_by_role("button", name=f"Starten ({n})").click()
        for _ in range(n):
            form = dlg.locator(".bulk-priv")
            expect(form).to_be_visible(timeout=30000)
            shot(page, "15b-helper-bulk")
            form.get_by_label(re.compile("sudo-Passwort von")).fill("sudo-Word-1")
            form.get_by_role("button", name="Adminrechte anfordern").click()
            expect(form).to_have_count(0, timeout=90000)
        expect(dlg.get_by_text(f"{n} aktualisiert, 0 fehlgeschlagen, 0 übersprungen.")).to_be_visible(timeout=180000)
        dlg.get_by_role("button", name="Schließen").last.click()

    # Backup reports: one per finished run, downloadable.
    page.goto(BASE + "/reports")
    expect(page.locator("table tbody tr").first).to_be_visible(timeout=10000)
    page.locator("table tbody tr").first.click()
    dlg = page.get_by_role("dialog", name=re.compile("Backup-Bericht: "))
    expect(dlg.locator(".timeline li").first).to_be_visible(timeout=10000)
    shot(page, "15c-report")
    with page.expect_download() as dl:
        dlg.get_by_role("button", name="Herunterladen (HTML)").click()
    assert dl.value.suggested_filename.startswith("backup-report-"), dl.value.suggested_filename
    dlg.get_by_role("button", name="Schließen").last.click()
    with page.expect_download() as dl:
        page.get_by_role("button", name="Übersicht exportieren").click()
    assert "summary" in dl.value.suggested_filename

    # Light theme and English.
    page.get_by_role("link", name=re.compile("Test Admin")).click()
    page.get_by_label("Darstellung").select_option("light")
    page.get_by_label("Sprache").select_option("en")
    page.get_by_role("button", name="Speichern").first.click()
    expect(page.get_by_role("heading", name="My account")).to_be_visible()
    shot(page, "16-account-light-en")

    # Mobile layout.
    page.set_viewport_size({"width": 390, "height": 800})
    page.goto(BASE + "/servers")
    shot(page, "17-mobile")
    browser.close()

# Expected validation responses (e.g. 422 for a wrong key passphrase, 502
# for the deliberately failing test mail) are logged by the browser as
# failed resources; everything else is an error.
errors = [e for e in errors if not re.search(r"status of (4\d\d|502)", e)]
assert not errors, f"browser console errors: {errors}"
print("E2E OK")
