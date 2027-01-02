package docsync

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Each listing covers a particular build, independent of the current release
// in the changelog and of the weekly conformance runs.
func TestCertificationScope(t *testing.T) {
	const base = "https://openid.net/certification/"
	const fapiRecord = base + "certified-fapi-2-0-op-security-profile-final-message-signing-final/"
	const providers = base + "certified-openid-providers-profiles/"
	const issuerRecord = base + "certified-oid4vci-haip-final/"
	const logout = base + "certified-openid-providers-for-logout-profiles/"
	const implementations = base + "certified-openid-connect-implementations/"
	root := repoRoot(t)
	for _, name := range append(trackedDocs(t, root), "README.md", "deploy/conformance/README.md") {
		body, err := os.ReadFile(filepath.Join(root, name))
		if err != nil {
			t.Fatal(err)
		}
		text := strings.Join(strings.Fields(markdownMarks.Replace(string(body))), " ")
		if claim := conflictingClaim(text); claim != "" {
			t.Errorf("%s: %q conflicts with the published OpenID records", name, claim)
		}
		require := func(version, record string) {
			t.Helper()
			if !strings.Contains(text, version) || !strings.Contains(text, record) {
				t.Errorf("%s: name %s and link %s", name, version, record)
			}
		}
		switch name {
		case "README.md", "docs/oid4vci.md", "docs/introduction.md", "docs/roadmap.md", "deploy/conformance/README.md":
			require("Signari 2026.12.31 (25d07cd7)", issuerRecord)
			require("OpenID4VCI 1.0", "HAIP")
			require("SD-JWT", "wallet")
		}
		switch name {
		case "README.md":
			require(fapiRelease, fapiRecord)
			require(oidcRelease, providers)
			require(oidcRelease, logout)
		case "docs/introduction.md", "docs/roadmap.md", "deploy/conformance/README.md":
			require(fapiRelease, fapiRecord)
			require(oidcRelease, implementations)
		case "docs/fapi2.md":
			require(fapiRelease, fapiRecord)
		case "docs/logout.md":
			require(oidcRelease, logout)
		}
		if name == "README.md" {
			if !strings.Contains(string(body), `<a href="https://openid.net/certification/"><img src="https://openid.net/wordpress-content/uploads/2016/05/oid-l-certification-mark-l-cmyk-150dpi-90mm.jpg"`) ||
				!strings.Contains(text, "OpenID® Certified™") || !strings.Contains(text, "OpenID Foundation") {
				t.Error("README.md: keep the official mark, its certification link and ownership notice together")
			}
		}
	}
}

const (
	fapiRelease = "Signari v0.3.0"
	oidcRelease = "Signari v0.5.1"
)

var markdownMarks = strings.NewReplacer(">", " ", "*", "")

// Check the forms used in the README and docs, including the old blanket
// disclaimer. A discussion of unrelated standards such as FIPS is legitimate.
var staleCertification = regexp.MustCompile(`(?i)\b(?:not yet certified|neither certified nor independently audited|signari has not been certified|the profile is not certified|certification has not been obtained|certification is on the roadmap)\b`)
var certifiedVersion = regexp.MustCompile(`(?i)\b(?:certified (Signari v[0-9.]+)|(Signari v[0-9.]+) is (?:OpenID )?certified)\b(?: for (?:six |four )?(OpenID Connect|FAPI 2\.0)\b)?`)

func conflictingClaim(text string) string {
	if stale := staleCertification.FindString(text); stale != "" {
		return stale
	}
	for _, claim := range certifiedVersion.FindAllStringSubmatch(text, -1) {
		want := fapiRelease
		if strings.EqualFold(claim[3], "OpenID Connect") {
			want = oidcRelease
		}
		if !strings.EqualFold(claim[1]+claim[2], want) {
			return claim[0]
		}
	}
	return ""
}

func TestCertificationWording(t *testing.T) {
	for text, conflict := range map[string]bool{
		"Binary self-certified Signari v0.5.1 for six OpenID Connect profiles.": false,
		"Binary self-certified Signari v0.3.0 for six OpenID Connect profiles.": true,
		"Binary self-certified Signari v0.5.1 for four FAPI 2.0 profiles.":      true,
		"Binary self-certified Signari v0.6.0 for six OpenID Connect profiles.": true,
		"Binary self-certified Signari v0.3.0 for four profiles.":               false,
		"Signari has not had an independent security audit.":                    false,
		"Signari has not been certified by the OpenID Foundation.":              true,
		"The profile is not certified.":                                         true,
		"Binary self-certified Signari v0.5.1 for four profiles.":               true,
		"Signari v0.5.1 is OpenID Certified.":                                   true,
	} {
		if (conflictingClaim(text) != "") != conflict {
			t.Errorf("wrong certification scope for %q", text)
		}
	}
}
