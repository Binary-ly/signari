package docsync

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The public listing is evidence for one release. Keep its version independent
// of the current release in the changelog and of the weekly conformance runs.
func TestCertificationScope(t *testing.T) {
	const record = "https://openid.net/certification/certified-fapi-2-0-op-security-profile-final-message-signing-final/"
	root := repoRoot(t)
	for _, name := range append(trackedDocs(t, root), "README.md", "deploy/conformance/README.md") {
		body, err := os.ReadFile(filepath.Join(root, name))
		if err != nil {
			t.Fatal(err)
		}
		text := strings.Join(strings.Fields(markdownMarks.Replace(string(body))), " ")
		if claim := conflictingClaim(text); claim != "" {
			t.Errorf("%s: %q conflicts with the FAPI record for %s", name, claim, certifiedRelease)
		}
		switch name {
		case "README.md", "docs/introduction.md", "docs/fapi2.md", "docs/roadmap.md":
			if !strings.Contains(text, certifiedRelease) || !strings.Contains(text, record) {
				t.Errorf("%s: name %s and link the Foundation's FAPI record", name, certifiedRelease)
			}
		}
		if name == "README.md" {
			if !strings.Contains(string(body), `<a href="https://openid.net/certification/"><img src="https://openid.net/wordpress-content/uploads/2016/05/oid-l-certification-mark-l-cmyk-150dpi-90mm.jpg"`) ||
				!strings.Contains(text, "OpenID® Certified™") || !strings.Contains(text, "OpenID Foundation") {
				t.Error("README.md: keep the official mark, its certification link and ownership notice together")
			}
		}
	}
}

const certifiedRelease = "Signari v0.3.0"

var markdownMarks = strings.NewReplacer(">", " ", "*", "")

// Check the forms used in the README and docs, including the old blanket
// disclaimer. A discussion of unrelated standards such as FIPS is legitimate.
var staleCertification = regexp.MustCompile(`(?i)\b(?:not yet certified|neither certified nor independently audited|signari has not been certified|the profile is not certified|certification has not been obtained|certification is on the roadmap)\b`)
var certifiedVersion = regexp.MustCompile(`(?i)\b(?:certified (Signari v[0-9.]+)|(Signari v[0-9.]+) is (?:OpenID )?certified)\b`)

func conflictingClaim(text string) string {
	if stale := staleCertification.FindString(text); stale != "" {
		return stale
	}
	for _, claim := range certifiedVersion.FindAllStringSubmatch(text, -1) {
		if !strings.EqualFold(claim[1]+claim[2], certifiedRelease) {
			return claim[0]
		}
	}
	return ""
}

func TestCertificationWording(t *testing.T) {
	for text, conflict := range map[string]bool{
		"Binary self-certified Signari v0.3.0 for four profiles.":  false,
		"Signari has not had an independent security audit.":       false,
		"Signari has not been certified by the OpenID Foundation.": true,
		"The profile is not certified.":                            true,
		"Binary self-certified Signari v0.5.1 for four profiles.":  true,
		"Signari v0.5.1 is OpenID Certified.":                      true,
	} {
		if (conflictingClaim(text) != "") != conflict {
			t.Errorf("wrong certification scope for %q", text)
		}
	}
}
