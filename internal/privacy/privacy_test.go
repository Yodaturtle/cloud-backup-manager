package privacy

import (
	"context"
	"encoding/json"
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"cloudbackupmanager/internal/settings"
	"cloudbackupmanager/internal/testutil"
)

func live(t *testing.T) Live {
	t.Helper()
	s := settings.Defaults("Europe/Berlin")
	s.General.ExternalURL = "https://backup.example.org"
	loc, _ := time.LoadLocation("Europe/Berlin")
	return Live{Settings: s, Version: "9.9.9", Now: time.Date(2026, 1, 1, 11, 30, 0, 0, time.UTC), Location: loc}
}

func find(r Report, id string) *Category {
	for i := range r.Categories {
		if r.Categories[i].ID == id {
			return &r.Categories[i]
		}
	}
	return nil
}

func TestLanguagePacksMatch(t *testing.T) {
	keys := func(m map[string]string) []string {
		var out []string
		for k := range m {
			out = append(out, k)
		}
		sort.Strings(out)
		return out
	}
	if strings.Join(keys(textsDE), ",") != strings.Join(keys(textsEN), ",") {
		t.Fatal("German and English texts have different keys")
	}
	for k, v := range textsDE {
		if strings.Count(v, "%") != strings.Count(textsEN[k], "%") {
			t.Errorf("%s: placeholders differ", k)
		}
	}
	src, err := os.ReadFile("registry.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range regexp.MustCompile(`t\("([a-z_.]+)"[,)]`).FindAllStringSubmatch(string(src), -1) {
		if _, ok := textsDE[m[1]]; !ok {
			t.Errorf("text %q missing", m[1])
		}
	}
	for _, list := range [][]string{Types, OriginTerms, StorageTerms, DeletionTerms, TransferKinds, Locations, AllFlags} {
		for _, term := range list {
			found := false
			for _, prefix := range []string{"type.", "origin.", "storage.", "deletion.", "transfer.", "location.", "flag."} {
				if _, ok := textsDE["label."+prefix+term]; ok {
					found = true
				}
			}
			if !found {
				t.Errorf("no label for term %q", term)
			}
		}
	}
}

func TestReportStructure(t *testing.T) {
	for _, lang := range []string{"de", "en"} {
		r := Build(lang, live(t))
		if r.Schema != "privacy-report/1" || r.Application != Product || r.Kind != "application" || r.Version != "9.9.9" ||
			r.Installation != "https://backup.example.org" || r.Created != "2026-01-01T12:30:00+01:00" || r.Scope == "" {
			t.Fatalf("%s header: %+v", lang, r)
		}
		raw, _ := json.Marshal(r)
		if len(raw) > 1<<20 || len(r.Categories) > 200 {
			t.Fatal("report exceeds the transfer limits")
		}
		// Every key present, also when empty.
		var generic map[string]any
		json.Unmarshal(raw, &generic)
		for _, k := range []string{"schema", "application", "kind", "version", "installation", "created", "scope", "categories", "notices"} {
			if _, ok := generic[k]; !ok {
				t.Errorf("header key %s missing", k)
			}
		}
		notices := generic["notices"].(map[string]any)
		for _, k := range NoticeFlags {
			if _, ok := notices[k]; !ok {
				t.Errorf("notice key %s missing", k)
			}
		}
		ids := map[string]bool{}
		lastType := -1
		hasEnvironment := false
		for i, c := range r.Categories {
			cat := generic["categories"].([]any)[i].(map[string]any)
			for _, k := range []string{"id", "title", "type", "state", "persons", "fields", "purpose", "origin", "storage", "retention",
				"deletion", "access", "transfer", "flags", "note"} {
				if _, ok := cat[k]; !ok {
					t.Errorf("%s: key %s missing", c.ID, k)
				}
			}
			if !regexp.MustCompile(`^[a-z_]+$`).MatchString(c.ID) || ids[c.ID] {
				t.Errorf("invalid or duplicate id %q", c.ID)
			}
			ids[c.ID] = true
			typeIdx := -1
			for j, ty := range Types {
				if ty == c.Type {
					typeIdx = j
				}
			}
			if typeIdx < lastType || typeIdx < 0 {
				t.Errorf("%s: type %q out of order", c.ID, c.Type)
			}
			lastType = typeIdx
			hasEnvironment = hasEnvironment || c.Type == "environment"
			if c.State != "active" && c.State != "disabled" {
				t.Errorf("%s: state %q", c.ID, c.State)
			}
			if c.Title == "" || c.Purpose == "" || len(c.Persons) == 0 || len(c.Fields) == 0 || len(c.Access) == 0 || c.Retention.Text == "" {
				t.Errorf("%s: incomplete", c.ID)
			}
			for _, x := range c.Origin {
				if !contains(OriginTerms, x.Term) || (x.Term == "other" && x.Text == "") {
					t.Errorf("%s: origin %+v", c.ID, x)
				}
			}
			serverSide := false
			for _, x := range c.Storage {
				if !contains(StorageTerms, x.Term) || (x.Term == "other" && x.Text == "") {
					t.Errorf("%s: storage %+v", c.ID, x)
				}
				serverSide = serverSide || contains([]string{"database", "files", "log_file", "stdout"}, x.Term)
			}
			if serverSide && c.Access[len(c.Access)-1] != pack(lang)["access.operator"] {
				t.Errorf("%s: the server operator must be the last access entry", c.ID)
			}
			rt := c.Retention
			if !contains(RetentionKind, rt.Kind) {
				t.Errorf("%s: retention kind %q", c.ID, rt.Kind)
			}
			if rt.Kind == "period" && (rt.Value == nil || !contains(Units, rt.Unit) || !contains(FromTerms, rt.From) || (rt.From == "event") != (rt.FromText != "")) {
				t.Errorf("%s: retention %+v", c.ID, rt)
			}
			if rt.Kind != "period" && (rt.Value != nil || rt.Unit != "" || rt.From != "") {
				t.Errorf("%s: retention %+v", c.ID, rt)
			}
			if !contains(DeletionTerms, c.Deletion.Term) {
				t.Errorf("%s: deletion %+v", c.ID, c.Deletion)
			}
			for _, x := range c.Transfer {
				if !contains(TransferKinds, x.Kind) || !contains(Locations, x.Location) || (x.State != "active" && x.State != "disabled") {
					t.Errorf("%s: transfer %+v", c.ID, x)
				}
			}
			flags := map[string]bool{}
			for _, fl := range c.Flags {
				if !contains(AllFlags, fl) {
					t.Errorf("%s: flag %q", c.ID, fl)
				}
				flags[fl] = true
			}
			for _, fd := range c.Fields {
				for _, fl := range fd.Flags {
					if !flags[fl] {
						t.Errorf("%s: field flag %q not on the category", c.ID, fl)
					}
				}
			}
		}
		if !hasEnvironment {
			t.Error("the operating environment must be listed")
		}
	}
}

func TestLiveValues(t *testing.T) {
	l := live(t)
	r := Build("de", l)
	audit := find(r, "audit_log")
	if audit.Retention.Kind != "period" || *audit.Retention.Value != 365 || !strings.Contains(audit.Retention.Text, "365 Tage nach Erstellung") ||
		!strings.Contains(audit.Retention.Setting, "Aufbewahrung → Audit-Protokoll") {
		t.Fatalf("audit retention: %+v", audit.Retention)
	}
	if find(r, "auth_log").State != "disabled" || !contains(r.Notices.Disabled, "auth_log") {
		t.Error("disabled sign-in log must be reported")
	}
	if find(r, "notifications").State != "disabled" || len(find(r, "notifications").Transfer) != 0 {
		t.Error("unconfigured mail must not list a transfer")
	}
	if len(find(r, "user_accounts").Transfer) != 0 {
		t.Error("unconfigured single sign-on must not list a transfer")
	}

	l.Settings.Retention.AuditDays = 0
	l.Settings.Retention.ExportHours = 1
	l.AuthLogFile = "/data/logs/auth.log"
	l.Settings.Mail.SMTPHost = "mail.example.org"
	l.Settings.SSO.Issuer = "https://id.example.org/realms/main"
	l.Settings.SSO.Enabled = true
	r = Build("de", l)
	audit = find(r, "audit_log")
	if audit.Retention.Kind != "forever" || audit.Retention.Value != nil || !contains(audit.Flags, "forever") || !contains(r.Notices.Forever, "audit_log") {
		t.Fatalf("permanent audit log: %+v %v", audit.Retention, audit.Flags)
	}
	if ex := find(r, "exports"); *ex.Retention.Value != 1 || !strings.HasPrefix(ex.Retention.Text, "1 Stunde nach") {
		t.Errorf("exports: %+v", ex.Retention)
	}
	if a := find(r, "auth_log"); a.State != "active" || a.Storage[0].Text != "/data/logs/auth.log" {
		t.Errorf("auth log: %+v", a)
	}
	n := find(r, "notifications")
	if len(n.Transfer) != 1 || n.Transfer[0].State != "disabled" || n.Transfer[0].Recipient != "mail.example.org" {
		t.Errorf("configured but disabled mail: %+v", n.Transfer)
	}
	u := find(r, "user_accounts")
	if len(u.Transfer) != 1 || u.Transfer[0].Recipient != "id.example.org" || u.Transfer[0].State != "active" || !contains(u.Flags, "third_party") {
		t.Errorf("identity provider: %+v %v", u.Transfer, u.Flags)
	}
	l.Unclassified = []string{"new_table"}
	if r = Build("en", l); strings.Join(r.Notices.Unclassified, ",") != "new_table" {
		t.Error("unclassified items must be reported")
	}
}

func TestEveryColumnIsClassified(t *testing.T) {
	db := testutil.DB(t)
	missing, err := Unclassified(context.Background(), db)
	if err != nil {
		t.Fatal(err)
	}
	if len(missing) > 0 {
		t.Fatalf("not classified in privacy.Columns: %v", missing)
	}
	// No stale entries and only existing categories.
	r := Build("en", live(t))
	for tbl, cs := range Columns {
		for col, cat := range cs {
			var n int
			if err := db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info(?) WHERE name = ?`, tbl, col).Scan(&n); err != nil || n != 1 {
				t.Errorf("stale classification %s.%s", tbl, col)
			}
			if cat != NotPersonal && find(r, cat) == nil {
				t.Errorf("%s.%s: unknown category %q", tbl, col, cat)
			}
		}
	}
}

func TestMarkdownFromSameStructure(t *testing.T) {
	l := live(t)
	l.Settings.Mail.SMTPHost = "mail.example.org"
	r := Build("de", l)
	md := Markdown(r, "de", l.Location)
	for _, want := range []string{"# Datenschutzbericht\n", "- **Anwendung:** Cloud Backup Manager\n", "- **Art:** Anwendung\n",
		"- **Erstellt:** 01.01.2026 12:30 CET\n", "- **Struktur:** privacy-report/1\n", "## Geltungsbereich\n", "## Inhaltsdaten\n",
		"## Betriebsumgebung\n", "## Auffälligkeiten\n", "- **Ausgeschaltet:** ",
		"mail.example.org (E-Mail-Versand, Ort unbekannt): ", "(ausgeschaltet)", "(Freitext, Besondere Kategorien (Art. 9 DSGVO), Daten von Kindern möglich)"} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown lacks %q", want)
		}
	}
	for _, c := range r.Categories {
		if !strings.Contains(md, "\n### "+c.Title+"\n") || !strings.Contains(md, c.Retention.Text) {
			t.Errorf("markdown lacks category %s", c.ID)
		}
	}
	if strings.Contains(md, "label.") || strings.Contains(md, "%!") {
		t.Error("untranslated text in markdown")
	}
	en := Markdown(Build("en", l), "en", l.Location)
	if !strings.HasPrefix(en, "# Privacy report\n") || strings.Contains(en, "label.") {
		t.Error("english markdown")
	}
	if got := FileName("Cloud Backup Manager", time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)); got != "datenschutzbericht-cloud-backup-manager-2026-01-01.md" {
		t.Errorf("file name %q", got)
	}
}
