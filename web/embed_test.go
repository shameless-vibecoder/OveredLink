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
		"PLAY WORLD MODE", "RPCS3 uses direct P2P UDP 3658",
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
