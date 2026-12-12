// Package privacy builds the privacy report (structure privacy-report/1):
// a description of every kind of data the application stores, processes
// or passes on, enriched with the current settings. The registry in
// registry.go is the single source; the JSON object, the user interface and
// the Markdown export are all generated from it.
package privacy

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// Schema is the structure version of the report.
const Schema = "privacy-report/1"

// Product is the name of the application.
const Product = "Cloud Backup Manager"

// Field is one data field of a category.
type Field struct {
	Name  string   `json:"name"`
	Flags []string `json:"flags"`
}

// Term is a fixed term with an optional explanation.
type Term struct {
	Term string `json:"term"`
	Text string `json:"text"`
}

// Retention describes how long data is kept.
type Retention struct {
	Kind     string `json:"kind"`
	Value    *int   `json:"value"`
	Unit     string `json:"unit"`
	From     string `json:"from"`
	FromText string `json:"from_text"`
	Setting  string `json:"setting"`
	Text     string `json:"text"`
}

// Transfer is one recipient data is passed on to.
type Transfer struct {
	Recipient string `json:"recipient"`
	Kind      string `json:"kind"`
	Data      string `json:"data"`
	Purpose   string `json:"purpose"`
	Location  string `json:"location"`
	Country   string `json:"country"`
	State     string `json:"state"`
}

// Category is one entry of the report with the 15 fixed attributes.
type Category struct {
	ID        string     `json:"id"`
	Title     string     `json:"title"`
	Type      string     `json:"type"`
	State     string     `json:"state"`
	Persons   []string   `json:"persons"`
	Fields    []Field    `json:"fields"`
	Purpose   string     `json:"purpose"`
	Origin    []Term     `json:"origin"`
	Storage   []Term     `json:"storage"`
	Retention Retention  `json:"retention"`
	Deletion  Term       `json:"deletion"`
	Access    []string   `json:"access"`
	Transfer  []Transfer `json:"transfer"`
	Flags     []string   `json:"flags"`
	Note      string     `json:"note"`
}

// Notices is part 4 of the report: category ids per flag, table and
// field names for unclassified.
type Notices struct {
	Forever      []string `json:"forever"`
	Environment  []string `json:"environment"`
	ThirdParty   []string `json:"third_party"`
	ThirdCountry []string `json:"third_country"`
	Disabled     []string `json:"disabled"`
	Special      []string `json:"special"`
	Minors       []string `json:"minors"`
	Unclassified []string `json:"unclassified"`
}

// Report is the complete privacy report.
type Report struct {
	Schema       string     `json:"schema"`
	Application  string     `json:"application"`
	Kind         string     `json:"kind"`
	Version      string     `json:"version"`
	Installation string     `json:"installation"`
	Created      string     `json:"created"`
	Scope        string     `json:"scope"`
	Categories   []Category `json:"categories"`
	Notices      Notices    `json:"notices"`
}

// Fixed vocabularies.
var (
	Types         = []string{"content", "accounts", "communication", "files", "logs", "sessions", "technical", "environment"}
	OriginTerms   = []string{"self", "admin", "identity_provider", "import", "system", "external", "other"}
	StorageTerms  = []string{"database", "files", "log_file", "stdout", "browser", "cookie", "memory", "external", "other"}
	RetentionKind = []string{"period", "forever", "with_object", "session", "environment", "none"}
	Units         = []string{"minutes", "hours", "days", "months", "years"}
	FromTerms     = []string{"created", "last_activity", "end", "event"}
	DeletionTerms = []string{"automatic", "anonymized", "with_object", "manual", "environment", "none"}
	TransferKinds = []string{"identity_provider", "mail_service", "external_api", "own_application", "payment", "other"}
	Locations     = []string{"eu", "third_country", "operator", "unknown"}
	// NoticeFlags are the flags listed under "notices", in report order.
	NoticeFlags = []string{"forever", "environment", "third_party", "third_country", "disabled", "special", "minors", "unclassified"}
	// AllFlags are all category and field flags.
	AllFlags = []string{"forever", "environment", "third_party", "third_country", "disabled", "special", "minors", "free_text", "identifier", "unclassified"}
)

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// finish derives the automatic flags of a category and orders them.
func finish(c *Category) {
	set := map[string]bool{}
	for _, f := range c.Flags {
		set[f] = true
	}
	for _, f := range c.Fields {
		for _, x := range f.Flags {
			set[x] = true
		}
	}
	if c.Retention.Kind == "forever" || c.Deletion.Term == "none" {
		set["forever"] = true
	}
	if c.Retention.Kind == "environment" || c.Deletion.Term == "environment" {
		set["environment"] = true
	}
	if c.State == "disabled" {
		set["disabled"] = true
	}
	for _, t := range c.Transfer {
		if t.State != "active" {
			continue
		}
		if t.Kind != "own_application" && t.Location != "operator" {
			set["third_party"] = true
		}
		if t.Location == "third_country" {
			set["third_country"] = true
		}
	}
	c.Flags = []string{}
	for _, f := range AllFlags {
		if set[f] {
			c.Flags = append(c.Flags, f)
		}
	}
}

// assemble sorts the categories by type (stable within a type), derives
// flags and fills the notices.
func assemble(r *Report, unclassified []string) {
	order := map[string]int{}
	for i, t := range Types {
		order[t] = i
	}
	sort.SliceStable(r.Categories, func(i, j int) bool { return order[r.Categories[i].Type] < order[r.Categories[j].Type] })
	n := Notices{Forever: []string{}, Environment: []string{}, ThirdParty: []string{}, ThirdCountry: []string{}, Disabled: []string{},
		Special: []string{}, Minors: []string{}, Unclassified: append([]string{}, unclassified...)}
	for i := range r.Categories {
		c := &r.Categories[i]
		finish(c)
		for _, f := range c.Flags {
			switch f {
			case "forever":
				n.Forever = append(n.Forever, c.ID)
			case "environment":
				n.Environment = append(n.Environment, c.ID)
			case "third_party":
				n.ThirdParty = append(n.ThirdParty, c.ID)
			case "third_country":
				n.ThirdCountry = append(n.ThirdCountry, c.ID)
			case "disabled":
				n.Disabled = append(n.Disabled, c.ID)
			case "special":
				n.Special = append(n.Special, c.ID)
			case "minors":
				n.Minors = append(n.Minors, c.ID)
			}
		}
	}
	r.Notices = n
}

// noticeList returns the ids (or names) listed for a notice flag.
func (n Notices) list(flag string) []string {
	switch flag {
	case "forever":
		return n.Forever
	case "environment":
		return n.Environment
	case "third_party":
		return n.ThirdParty
	case "third_country":
		return n.ThirdCountry
	case "disabled":
		return n.Disabled
	case "special":
		return n.Special
	case "minors":
		return n.Minors
	case "unclassified":
		return n.Unclassified
	}
	return nil
}

// Labels returns the display names of all fixed terms and attribute
// names in one language, for rendering the report.
func Labels(lang string) map[string]string {
	p := pack(lang)
	out := map[string]string{}
	for k, v := range p {
		if strings.HasPrefix(k, "label.") {
			out[strings.TrimPrefix(k, "label.")] = v
		}
	}
	return out
}

// FileName is the export file name for a report created at t.
func FileName(application string, t time.Time) string {
	slug := strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			return r
		case r >= 'A' && r <= 'Z':
			return r + 32
		}
		return '-'
	}, application)
	for strings.Contains(slug, "--") {
		slug = strings.ReplaceAll(slug, "--", "-")
	}
	slug = strings.Trim(slug, "-")
	if slug == "" {
		slug = "application"
	}
	return fmt.Sprintf("datenschutzbericht-%s-%s.md", slug, t.Format("2006-01-02"))
}

// Markdown renders the report as Markdown in the structure of
// privacy-report/1.
func Markdown(r Report, lang string, loc *time.Location) string {
	l := Labels(lang)
	var b strings.Builder
	line := func(label, value string) { fmt.Fprintf(&b, "- **%s:** %s\n", label, value) }
	created := r.Created
	if t, err := time.Parse(time.RFC3339, r.Created); err == nil {
		if loc == nil {
			loc = time.UTC
		}
		created = t.In(loc).Format(l["date_format"])
	}
	fmt.Fprintf(&b, "# %s\n\n", l["report_title"])
	line(l["application"], r.Application)
	line(l["kind"], l["kind."+r.Kind])
	line(l["version"], r.Version)
	line(l["installation"], r.Installation)
	line(l["created"], created)
	line(l["schema"], r.Schema)
	fmt.Fprintf(&b, "\n## %s\n\n%s\n", l["scope"], r.Scope)
	current := ""
	for _, c := range r.Categories {
		if c.Type != current {
			current = c.Type
			fmt.Fprintf(&b, "\n## %s\n", l["type."+c.Type])
		}
		fmt.Fprintf(&b, "\n### %s\n\n", c.Title)
		line(l["flags"], orNone(labelsOf(l, "flag.", c.Flags, ", "), l))
		line(l["persons"], orNone(strings.Join(c.Persons, ", "), l))
		line(l["fields"], orNone(fieldsText(l, c.Fields), l))
		line(l["purpose"], c.Purpose)
		line(l["origin"], orNone(termsText(l, "origin.", c.Origin), l))
		line(l["storage"], orNone(termsText(l, "storage.", c.Storage), l))
		line(l["retention"], c.Retention.Text)
		line(l["deletion"], termsText(l, "deletion.", []Term{c.Deletion}))
		line(l["access"], orNone(strings.Join(c.Access, ", "), l))
		line(l["transfer"], orNone(TransfersText(l, c.Transfer), l))
		if c.Note != "" {
			line(l["note"], c.Note)
		}
	}
	fmt.Fprintf(&b, "\n## %s\n\n", l["notices"])
	titles := map[string]string{}
	for _, c := range r.Categories {
		titles[c.ID] = c.Title
	}
	found := false
	for _, f := range NoticeFlags {
		ids := r.Notices.list(f)
		if len(ids) == 0 {
			continue
		}
		found = true
		names := make([]string, len(ids))
		for i, id := range ids {
			names[i] = id
			if t, ok := titles[id]; ok {
				names[i] = t
			}
		}
		line(l["flag."+f], strings.Join(names, ", "))
	}
	if !found {
		b.WriteString(l["none"] + "\n")
	}
	return b.String()
}

func orNone(s string, l map[string]string) string {
	if s == "" {
		return l["none"]
	}
	return s
}

func labelsOf(l map[string]string, prefix string, terms []string, sep string) string {
	out := make([]string, len(terms))
	for i, t := range terms {
		out[i] = l[prefix+t]
	}
	return strings.Join(out, sep)
}

func fieldsText(l map[string]string, fields []Field) string {
	out := make([]string, len(fields))
	for i, f := range fields {
		out[i] = f.Name
		if len(f.Flags) > 0 {
			out[i] += " (" + labelsOf(l, "flag.", f.Flags, ", ") + ")"
		}
	}
	return strings.Join(out, "; ")
}

func termsText(l map[string]string, prefix string, terms []Term) string {
	out := make([]string, len(terms))
	for i, t := range terms {
		out[i] = l[prefix+t.Term]
		if t.Text != "" {
			out[i] += " – " + t.Text
		}
	}
	return strings.Join(out, ", ")
}

// TransfersText renders recipients as "Recipient (kind, location): data –
// purpose".
func TransfersText(l map[string]string, ts []Transfer) string {
	out := make([]string, len(ts))
	for i, t := range ts {
		where := l["location."+t.Location]
		if t.Location == "third_country" && t.Country != "" {
			where = l["location.third_country"] + ": " + t.Country
		}
		s := fmt.Sprintf("%s (%s, %s): %s – %s", t.Recipient, l["transfer."+t.Kind], where, t.Data, t.Purpose)
		if t.State == "disabled" {
			s += " (" + l["state.disabled"] + ")"
		}
		out[i] = s
	}
	return strings.Join(out, "; ")
}
