// SPDX-License-Identifier: MIT
package web

import (
	"regexp"
	"strings"
	"testing"
)

func TestEmbeddedPortalBugReportingAndSaveWarning(t *testing.T) {
	b, err := Files.ReadFile("index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(b)
	for _, want := range []string{
		"1 World Mode Save per OveredLink Account", "GPROG.DAT", "Found save data on server",
		"dev_hdd0/home/00000001/savedata/BLUS30516*", "BLUS30516GAMEDAT0C8/",
		"World Mode pilot/team records on the World server remain archived",
		"1. ACCOUNT SAVE", "LAUNCH ONLINE (WORLD + FREE BATTLE)", "RPCS3 uses direct P2P UDP 3658",
		`id="btn-report-bug"`, `id="bug-modal"`, `id="btn-copy-diagnostics"`, `aria-labelledby="bug-modal-title"`,
		"https://github.com/shameless-vibecoder/OveredV/issues/new?template=bug_report.yml",
		"https://github.com/shameless-vibecoder/OveredLink/issues/new?template=bug_report.yml",
		`id="motd-bar"`, `id="motd-badge"`, `id="motd-msg"`, `id="btn-motd-dismiss"`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("missing %q", want)
		}
	}
}

func TestEmbeddedPortalCSP(t *testing.T) {
	b, err := Files.ReadFile("index.html")
	if err != nil {
		t.Fatal(err)
	}
	// Inspect tags so text and CSS cannot masquerade as event attributes.
	tags := regexp.MustCompile(`(?s)<[^>]+>`).FindAllString(string(b), -1)
	event := regexp.MustCompile(`(?i)\s+on[a-z]+\s*=`)
	for _, tag := range tags {
		if event.MatchString(tag) {
			t.Errorf("inline event handler: %s", tag)
		}
	}
	scripts := regexp.MustCompile(`(?is)<script\b[^>]*>(.*?)</script\s*>`).FindAllStringSubmatch(string(b), -1)
	for _, script := range scripts {
		if strings.TrimSpace(script[1]) != "" {
			t.Error("inline script body violates CSP")
		}
	}
}

func TestEmbeddedPortalI18n(t *testing.T) {
	b, err := Files.ReadFile("i18n.js")
	if err != nil {
		t.Fatal(err)
	}
	js := string(b)
	for _, want := range []string{
		"window.OveredI18n",
		"LOCALES['zh-CN']",
	} {
		if !strings.Contains(js, want) {
			t.Errorf("i18n.js missing %q", want)
		}
	}
	for _, bad := range []string{
		`\.innerHTML\s*=`,
		`\beval\s*\(`,
		`\bnew\s+Function\b`,
	} {
		if regexp.MustCompile(bad).MatchString(js) {
			t.Errorf("i18n.js matches disallowed pattern %q", bad)
		}
	}
	htmlBytes, err := Files.ReadFile("index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(htmlBytes)
	if !strings.Contains(html, `id="btn-lang-toggle"`) {
		t.Error(`index.html missing id="btn-lang-toggle"`)
	}
	i18nIdx := strings.Index(html, `<script src="/i18n.js" defer></script>`)
	appIdx := strings.Index(html, `<script src="/app.js" defer></script>`)
	if i18nIdx < 0 || appIdx < 0 || i18nIdx >= appIdx {
		t.Errorf("expected i18n.js script tag before app.js (i18n=%d app=%d)", i18nIdx, appIdx)
	}
}
