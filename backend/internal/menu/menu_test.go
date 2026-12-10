package menu

import (
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"
)

func TestSectionsAreUniqueAndDescribed(t *testing.T) {
	seen := map[string]bool{}
	for _, s := range Sections {
		if seen[s.Key] {
			t.Errorf("duplicate section %q", s.Key)
		}
		seen[s.Key] = true
		if s.Label == "" || s.Help == "" {
			t.Errorf("%s: label and help are required", s.Key)
		}
	}
}

// Every optional section is a menu entry with that `feature`, and every gated
// menu entry is a section: otherwise Settings offers a switch that moves
// nothing, or the menu has an entry no setting can show.
func TestSectionsMatchTheMenu(t *testing.T) {
	src, err := os.ReadFile("../../../frontend/src/components/AppLayout.tsx")
	if err != nil {
		t.Fatal(err)
	}
	inMenu := map[string]bool{}
	for _, m := range regexp.MustCompile(`feature:\s*"([a-z-]+)"`).FindAllStringSubmatch(string(src), -1) {
		inMenu[m[1]] = true
	}
	for _, s := range Sections {
		if !inMenu[s.Key] {
			t.Errorf("section %q has no menu entry with feature: %q", s.Key, s.Key)
		}
	}
	for k := range inMenu {
		if !Known(k) {
			t.Errorf("menu entry with feature %q is not a section, so no setting can show it", k)
		}
	}
	for _, label := range Core {
		if !strings.Contains(string(src), `label: "`+label+`"`) {
			t.Errorf("core entry %q is not in the menu", label)
		}
	}
}

func TestShownOnlyWhenChosen(t *testing.T) {
	got := Shown(map[string]bool{"proxmox": true, "kubernetes": false})
	if len(got) != len(Sections) {
		t.Fatalf("Shown must answer for every section, got %d of %d", len(got), len(Sections))
	}
	if !got["proxmox"] || got["kubernetes"] || got["databases"] {
		t.Errorf("Shown = %v", got)
	}
}

func TestParseRefusesWhatItCannotApply(t *testing.T) {
	if _, err := Parse(json.RawMessage(`{"proxmox": true, "nope": true}`)); err == nil {
		t.Error("an unknown section was accepted")
	}
	if _, err := Parse(json.RawMessage(`{"proxmox": "yes"}`)); err == nil {
		t.Error("a non-boolean was accepted")
	}
	if _, err := Parse(json.RawMessage(`[1]`)); err == nil {
		t.Error("a non-object was accepted")
	}
	got, err := Parse(json.RawMessage(`{"proxmox": true, "logs": false}`))
	if err != nil || !got["proxmox"] || got["logs"] {
		t.Errorf("Parse = %v %v", got, err)
	}
}

func TestSeedFollowsUsage(t *testing.T) {
	got := SeedChoices(map[string]bool{"databases": true, "logs": true, "not-a-section": true})
	if !got["databases"] || !got["logs"] || got["kubernetes"] || got["behavior"] {
		t.Errorf("SeedChoices = %v", got)
	}
	if _, ok := got["not-a-section"]; ok {
		t.Error("a non-section leaked into the seed")
	}
}

// The admin guide lists every optional section, so the reference an operator
// reads cannot fall behind the code.
func TestAdminGuideListsEverySection(t *testing.T) {
	raw, err := os.ReadFile("../../../docs/admin-guide.md")
	if err != nil {
		t.Fatal(err)
	}
	guide := string(raw)
	i := strings.Index(guide, "### The side menu")
	if i < 0 {
		t.Fatal("docs/admin-guide.md has no 'The side menu' section")
	}
	end := strings.Index(guide[i+1:], "\n### ")
	part := guide[i : i+1+end]
	for _, s := range Sections {
		if !strings.Contains(part, "| "+s.Label+" |") {
			t.Errorf("the side menu section of the admin guide does not list %q", s.Label)
		}
	}
}
