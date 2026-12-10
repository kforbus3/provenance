package config

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// The example env files are what `make env` and the install guide start from, so
// a Settings value set there would arrive on every new install as an environment
// value -- the opposite of what moving it into Settings was for. Every Settings
// variable must be named in .env.example's reference list, and neither example may
// set one on a live line.
func TestEnvExamplesLeaveSettingsToTheWebInterface(t *testing.T) {
	for _, name := range []string{".env.example", ".env.production.example"} {
		raw, err := os.ReadFile("../../../" + name)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		text := string(raw)
		for _, d := range SettingDefs {
			if regexp.MustCompile(`(?m)^` + d.Env + `=`).MatchString(text) {
				t.Errorf("%s sets %s on a live line; it is a Settings value (%s)", name, d.Env, d.Group)
			}
			if name == ".env.example" && !strings.Contains(text, d.Env) {
				t.Errorf(".env.example does not list %s among the Settings values", d.Env)
			}
		}
	}
}

// gen-env.sh fills exactly the bare secret lines, so every secret in the examples
// must be one: a secret with an inline comment would be copied empty.
func TestEnvExampleSecretsAreBareLines(t *testing.T) {
	script, err := os.ReadFile("../../../deploy/scripts/gen-env.sh")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?s)secrets="([^"]+)"`).FindStringSubmatch(string(script))
	if m == nil {
		t.Fatal("no secrets list in gen-env.sh")
	}
	for _, name := range []string{".env.example", ".env.production.example"} {
		raw, _ := os.ReadFile("../../../" + name)
		for _, s := range strings.Fields(m[1]) {
			if !regexp.MustCompile(`(?m)^` + s + `=$`).Match(raw) {
				t.Errorf("%s: %s is not a bare %q line, so gen-env.sh would not fill it", name, s, s+"=")
			}
		}
	}
}

// The admin guide's table lists every Settings value, so the reference an
// operator reads cannot fall behind the registry.
func TestAdminGuideListsEverySetting(t *testing.T) {
	raw, err := os.ReadFile("../../../docs/admin-guide.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range SettingDefs {
		if !strings.Contains(string(raw), "`"+d.Env+"`") {
			t.Errorf("docs/admin-guide.md does not list %s (%s)", d.Env, d.Label)
		}
	}
}

// A Settings value must reach only the backend. One that compose also hands to
// another container (PROV_CONTROL_URL fed the image builder) would split in two
// the first time someone changed it in Settings: the backend would use the new
// value and the sidecar the old one.
func TestSettingsVariablesReachOnlyTheBackend(t *testing.T) {
	var compose strings.Builder
	for _, p := range []string{
		"../../../deploy/compose/docker-compose.yml",
		"../../../deploy/compose/docker-compose.jumphost.yml",
		"../../../deploy/compose/docker-compose.ha.yml",
	} {
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		compose.Write(b)
	}
	text := compose.String()
	for _, d := range SettingDefs {
		if n := strings.Count(text, "${"+d.Env+":-") + strings.Count(text, "${"+d.Env+"}"); n > 1 {
			t.Errorf("%s is passed to %d places in compose; a Settings value may reach only the backend", d.Env, n)
		}
	}
}
