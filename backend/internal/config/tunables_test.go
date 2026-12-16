package config

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

// Every tunable has exactly one definition, its field exists on Config with the
// same type, and keys and environment variables are unique. A field added to
// Tunables without a definition would be copied from Config but never editable;
// a definition naming a missing field would panic at the first save.
func TestSettingDefsMatchTunables(t *testing.T) {
	tt := reflect.TypeOf(Tunables{})
	ct := reflect.TypeOf(Config{})
	byField := map[string]int{}
	keys, envs := map[string]bool{}, map[string]bool{}
	for _, d := range SettingDefs {
		byField[d.Field]++
		if keys[d.Key] {
			t.Errorf("duplicate key %s", d.Key)
		}
		keys[d.Key] = true
		if envs[d.Env] {
			t.Errorf("duplicate env %s", d.Env)
		}
		envs[d.Env] = true
		if !strings.HasPrefix(d.Env, "PROV_") {
			t.Errorf("%s: env %q lacks the PROV_ prefix", d.Key, d.Env)
		}
		tf, ok := tt.FieldByName(d.Field)
		if !ok {
			t.Errorf("%s: Tunables has no field %s", d.Key, d.Field)
			continue
		}
		cf, ok := ct.FieldByName(d.Field)
		if !ok || cf.Type != tf.Type {
			t.Errorf("%s: Config.%s missing or a different type", d.Key, d.Field)
		}
		if d.Label == "" || d.Help == "" || d.Group == "" {
			t.Errorf("%s: label, help and group are all required", d.Key)
		}
	}
	for i := 0; i < tt.NumField(); i++ {
		if n := byField[tt.Field(i).Name]; n != 1 {
			t.Errorf("Tunables.%s has %d definitions, want 1", tt.Field(i).Name, n)
		}
	}
}

// sampleText is a valid value for d that differs from the built-in default, so a
// test can tell whether Load read the variable at all.
func sampleText(d SettingDef) string {
	if d.Key == "certs.renew_before" {
		return "2h" // must stay under the 12h default certificate lifetime
	}
	switch d.Kind {
	case KindDuration, KindInt:
		return d.Max
	case KindBool:
		return "" // decided against the default below
	case KindURL:
		return "https://sample.example.test/x"
	case KindIntList:
		return "5986,6000"
	case KindStringList:
		return "alpha,beta.example"
	case KindEnum:
		// Any option but the default, or the test cannot tell "read the variable"
		// from "kept the default".
		for i := len(d.Options) - 1; i >= 0; i-- {
			if d.Options[i] != d.Default {
				return d.Options[i]
			}
		}
		return d.Options[0]
	case KindString:
		switch d.Key {
		case "jobs.scap_content_version":
			return "0.1.79"
		case "imaging.secret_prefix":
			return "secret/sample/path"
		}
		return "sampleuser"
	case KindSecret:
		return "sample-secret-value"
	}
	return ""
}

// The variable each definition names is the one Load reads into that field, and
// Load and Parse agree on the value. A wrong Env here would show one variable in
// Settings while Load quietly honoured another.
func TestSettingDefEnvIsWhatLoadReads(t *testing.T) {
	base, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	defaults := base.baseTunables()
	for _, d := range SettingDefs {
		text := sampleText(d)
		if d.Kind == KindBool {
			text = "true"
			if d.Get(&defaults).(bool) {
				text = "false"
			}
		}
		want, err := d.Parse(text)
		if err != nil {
			t.Fatalf("%s: sample %q does not parse: %v", d.Key, text, err)
		}
		t.Run(d.Key, func(t *testing.T) {
			t.Setenv(d.Env, text)
			c, err := Load()
			if err != nil {
				t.Fatal(err)
			}
			cur := c.baseTunables()
			got := d.Get(&cur)
			if !reflect.DeepEqual(got, want) {
				t.Errorf("Load read %v from %s=%q, Parse gives %v", got, d.Env, text, want)
			}
			if reflect.DeepEqual(got, d.Get(&defaults)) {
				t.Errorf("%s=%q left the default in place: Load does not read this variable", d.Env, text)
			}
		})
	}
}

func TestParseEnforcesBounds(t *testing.T) {
	d, _ := SettingDefByKey("monitor.concurrency")
	for _, bad := range []string{"0", "65", "x", "-1"} {
		if _, err := d.Parse(bad); err == nil {
			t.Errorf("monitor.concurrency accepted %q", bad)
		}
	}
	if v, err := d.Parse(" 8 "); err != nil || v != 8 {
		t.Errorf("monitor.concurrency 8: %v %v", v, err)
	}

	ret, _ := SettingDefByKey("retention.activity")
	if v, err := ret.Parse("0"); err != nil || v != time.Duration(0) {
		t.Errorf("0 means keep forever, got %v %v", v, err)
	}
	if _, err := ret.Parse("24h"); err == nil {
		t.Error("activity retention under 7 days was accepted")
	}

	u, _ := SettingDefByKey("aldgate.url")
	for _, bad := range []string{"ftp://x", "aldgate:9200", "http://user:pw@aldgate:9200", "https://"} {
		if _, err := u.Parse(bad); err == nil {
			t.Errorf("aldgate.url accepted %q", bad)
		}
	}
	if v, err := u.Parse(""); err != nil || v != "" {
		t.Errorf("empty URL turns the collector off: %v %v", v, err)
	}

	p, _ := SettingDefByKey("monitor.winrm_ports")
	if _, err := p.Parse("5986,70000"); err == nil {
		t.Error("port 70000 accepted")
	}
	if _, err := p.Parse(""); err == nil {
		t.Error("an empty port list was accepted")
	}

	s, _ := SettingDefByKey("aldgate.password")
	if _, err := s.Parse("a\nb"); err == nil {
		t.Error("a multi-line secret was accepted")
	}

	up, _ := SettingDefByKey("jobs.max_upload_bytes")
	if v, err := up.Parse("5368709120"); err != nil || v != int64(5368709120) {
		t.Errorf("max upload is an int64: %T %v %v", v, v, err)
	}

}

func TestFormatRoundTrips(t *testing.T) {
	c := &Config{}
	defaults, _ := Load()
	if defaults != nil {
		c = defaults
	}
	cur := c.baseTunables()
	for _, d := range SettingDefs {
		if d.Kind == KindSecret {
			continue
		}
		v := d.Get(&cur)
		text := d.Format(v)
		if d.Kind == KindURL && text == "" || d.Kind == KindString && text == "" {
			continue
		}
		back, err := d.Parse(text)
		if err != nil {
			// A default outside the UI's bounds is allowed (the environment is not
			// bounded), but every built-in default should be inside them.
			t.Errorf("%s: default %q does not parse back: %v", d.Key, text, err)
			continue
		}
		if !reflect.DeepEqual(back, v) {
			t.Errorf("%s: %v formats as %q and parses back as %v", d.Key, v, text, back)
		}
	}
	if got := formatDuration(720 * time.Hour); got != "720h" {
		t.Errorf("720h formats as %q", got)
	}
	if got := formatDuration(90 * time.Minute); got != "1h30m" {
		t.Errorf("90m formats as %q", got)
	}
}

// Stored values win over the environment, which wins over the default; a stored
// value that no longer parses is skipped without disturbing the rest.
func TestOverlayPrecedence(t *testing.T) {
	t.Setenv("PROV_PLAYBOOK_TIMEOUT", "45m")
	t.Setenv("PROV_MONITOR_CONCURRENCY", "4")
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if c.Live().PlaybookTimeout != 45*time.Minute {
		t.Fatalf("before any stored value, the environment applies: %v", c.Live().PlaybookTimeout)
	}
	errs := c.ApplyStored(map[string]string{
		"jobs.playbook_timeout":          "2h",
		"monitor.concurrency":            "999", // out of range: skipped
		"auth.access_token_ttl":          "5m",
		"containers.unknown_key":         "ignored",
		"aldgate.console_admin_password": "s3cret",
	})
	if len(errs) != 1 || !strings.Contains(errs[0].Error(), "monitor.concurrency") {
		t.Fatalf("want one error for monitor.concurrency, got %v", errs)
	}
	live := c.Live()
	if live.PlaybookTimeout != 2*time.Hour {
		t.Errorf("stored beats environment: %v", live.PlaybookTimeout)
	}
	if live.MonitorConcurrency != 4 {
		t.Errorf("a bad stored value leaves the environment's: %v", live.MonitorConcurrency)
	}
	if live.AccessTokenTTL != 5*time.Minute {
		t.Errorf("stored beats default: %v", live.AccessTokenTTL)
	}
	if live.AldgateConsoleAdminPassword != "s3cret" {
		t.Error("stored secret not applied")
	}
	if c.PlaybookTimeout != 45*time.Minute {
		t.Error("ApplyStored must not write Config's own fields (they are the environment's)")
	}

	// Removing the stored value falls back to the environment.
	c.ApplyStored(map[string]string{})
	if c.Live().PlaybookTimeout != 45*time.Minute {
		t.Errorf("after reset: %v", c.Live().PlaybookTimeout)
	}
}

func TestOverlayRejectsCrossFieldConflicts(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	_, errs := c.OverlayStored(map[string]string{"certs.user_cert_ttl": "1h", "certs.renew_before": "2h"})
	if len(errs) == 0 {
		t.Fatal("renew-before longer than the lifetime was accepted")
	}
	tun, _ := c.OverlayStored(map[string]string{"certs.user_cert_ttl": "1h", "certs.renew_before": "2h"})
	if tun.UserCertTTL != c.UserCertTTL {
		t.Error("a conflicting set must leave the base values in place")
	}
}

// A Config built by hand, as most tests do, reads its own fields through Live.
func TestLiveOnHandBuiltConfig(t *testing.T) {
	c := &Config{PlaybookTimeout: 7 * time.Minute, RDPWinRMPorts: []int{5986}}
	if c.Live().PlaybookTimeout != 7*time.Minute || len(c.Live().RDPWinRMPorts) != 1 {
		t.Errorf("hand-built Config: %+v", c.Live())
	}
	c.PlaybookTimeout = 8 * time.Minute
	if c.Live().PlaybookTimeout != 8*time.Minute {
		t.Error("without stored settings, Live follows the fields")
	}
}

// Each definition's Default is what Load gives with the variable unset, so the
// "default" shown in Settings is the value a reset really returns to.
func TestSettingDefDefaultsMatchLoad(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	cur := c.baseTunables()
	for _, d := range SettingDefs {
		if _, set := d.EnvValue(); set {
			t.Fatalf("%s is set in the test environment; unset it", d.Env)
		}
		got := d.Get(&cur)
		if d.Default == "" {
			if !reflect.ValueOf(got).IsZero() {
				t.Errorf("%s: Default is empty but Load gives %v", d.Key, got)
			}
			continue
		}
		want, err := d.Parse(d.Default)
		if err != nil {
			t.Errorf("%s: Default %q does not parse: %v", d.Key, d.Default, err)
			continue
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: Default %q but Load gives %v", d.Key, d.Default, got)
		}
	}
}

// Readers never see a half-applied save (run with -race).
func TestLiveIsSafeDuringApply(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 200; i++ {
			v := "1h"
			if i%2 == 0 {
				v = "2h"
			}
			c.ApplyStored(map[string]string{"jobs.playbook_timeout": v, "certs.user_cert_ttl": "24h"})
		}
	}()
	for i := 0; i < 2000; i++ {
		l := c.Live()
		if l.PlaybookTimeout != c.PlaybookTimeout && l.UserCertTTL != 24*time.Hour {
			t.Fatal("saw the playbook change without the certificate change from the same save")
		}
	}
	<-done
}

// Secure cookies follow the public URL when PROV_COOKIE_SECURE is unset, so an
// https deployment needs no extra line and a plain-http LAN install still logs in.
func TestCookieSecureFollowsThePublicURL(t *testing.T) {
	for url, want := range map[string]bool{
		"https://prov.example.test": true,
		"HTTPS://prov.example.test": true,
		"http://10.0.0.5:8080":      false,
	} {
		t.Setenv("PROV_PUBLIC_URL", url)
		t.Setenv("PROV_COOKIE_SECURE", "")
		c, err := Load()
		if err != nil {
			t.Fatalf("%s: %v", url, err)
		}
		if c.CookieSecure != want {
			t.Errorf("%s: CookieSecure = %v, want %v", url, c.CookieSecure, want)
		}
	}
	t.Setenv("PROV_PUBLIC_URL", "http://10.0.0.5:8080")
	t.Setenv("PROV_COOKIE_SECURE", "true")
	if c, _ := Load(); !c.CookieSecure {
		t.Error("an explicit true must still win")
	}
}

// A number too large for the field is refused, not wrapped.
func TestParseRefusesOverflow(t *testing.T) {
	d, _ := SettingDefByKey("auth.rate_limit_per_min")
	if _, err := d.Parse("9223372036854775807"); err == nil {
		t.Error("an int setting accepted a 64-bit value")
	}
	p, _ := SettingDefByKey("monitor.winrm_ports")
	if _, err := p.Parse("5986,4294967297"); err == nil {
		t.Error("a port list accepted a value past 32 bits")
	}
	up, _ := SettingDefByKey("jobs.max_upload_bytes")
	if v, err := up.Parse("107374182400"); err != nil || v != int64(107374182400) {
		t.Errorf("the int64 upload limit must still take 100 GiB: %v %v", v, err)
	}
}
