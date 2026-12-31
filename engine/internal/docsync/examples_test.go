package docsync

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"go/parser"
	"go/token"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

var exampleBinary = flag.String("example-binary", "", "absolute path to the CLI for the offline example tests")
var exampleFence = regexp.MustCompile("(?ms)^[ \\t]*```(sh|bash|shell|json|go|yaml|yml) *\\n(.*?)^[ \\t]*```[ \\t]*$")

// Parse examples as data. A pull request can put anything in a Markdown block,
// so never hand a block to a running shell. Only the offline file readers
// below may execute, with a fixed argument list and a temporary input file.
func TestDocumentedExamples(t *testing.T) {
	root := repoRoot(t)
	pages, err := filepath.Glob(filepath.Join(root, "docs", "*.md"))
	if err != nil {
		t.Fatal(err)
	}
	// The website also publishes project pages and the component guides
	// linked from the sidebar. Include their examples in the same checks.
	for _, name := range []string{"README.md", "SECURITY.md", "CONTRIBUTING.md", "CHANGELOG.md",
		"GOVERNANCE.md", "NOTICE.md", "CLA.md", "CODE_OF_CONDUCT.md"} {
		pages = append(pages, filepath.Join(root, name))
	}
	sidebar := readRaw(t, filepath.Join(root, styleSidebar))
	for _, m := range styleSidebarLink.FindAllStringSubmatch(sidebar, -1) {
		if strings.HasPrefix(m[1], "../") && strings.HasSuffix(m[1], "/README.md") {
			name := filepath.Join("docs", m[1])
			if !filepath.IsLocal(name) {
				t.Fatalf("guide outside the repository: %s", m[1])
			}
			pages = append(pages, filepath.Join(root, name))
		}
	}
	counts := map[string]int{}
	bin := *exampleBinary
	for _, page := range pages {
		data, err := os.ReadFile(page)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range exampleFence.FindAllSubmatchIndex(data, -1) {
			name := filepath.Base(page)
			kind, block := string(data[m[2]:m[3]]), string(data[m[4]:m[5]])
			where := fmt.Sprintf("%s:%d", strings.TrimPrefix(page, root+string(filepath.Separator)), 1+bytes.Count(data[:m[4]], []byte("\n")))
			if kind == "bash" || kind == "shell" {
				kind = "sh"
			}
			counts[kind]++
			if err := checkExample(name, kind, block); err != nil {
				t.Errorf("%s: %v", where, err)
				continue
			}
			if bin == "" || (kind != "yaml" && kind != "yml") {
				continue
			}
			var command, option string
			switch {
			case name == "authorization.md" && strings.HasPrefix(block, "types:\n"):
				command, option = "authz", "-model-file"
			case strings.HasPrefix(block, "version: 1\n"):
				command, err = readDocFile([]byte(block))
				if err != nil {
					t.Errorf("%s: %v", where, err)
					continue
				}
				if command != "flow" && command != "policy" {
					continue
				}
				option = "-" + command + "-file"
			default:
				continue
			}
			input := filepath.Join(t.TempDir(), "example.yaml")
			if err := os.WriteFile(input, []byte(block), 0600); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(bin, command, "test", option, input)
			cmd.Env = []string{"HOME=" + t.TempDir()}
			if output, err := cmd.CombinedOutput(); err != nil {
				t.Errorf("%s: %s test: %v\n%s", where, command, err, output)
			}
			counts[command]++
		}
	}
	minimum := map[string]int{"sh": 400, "go": 5, "json": 40, "yaml": 40}
	if bin != "" {
		minimum["policy"] = 1
		minimum["flow"] = 2
		minimum["authz"] = 4
	}
	for kind, n := range minimum {
		if counts[kind] < n {
			t.Errorf("found %d %s examples, expected at least %d", counts[kind], kind, n)
		}
	}
	t.Logf("examples checked: %v", counts)
}

func checkExample(page, kind, block string) error {
	switch kind {
	case "sh":
		cmd := exec.Command("bash", "--noprofile", "--norc", "-n")
		cmd.Env = []string{"LC_ALL=C"}
		// Check the exact text readers copy. An unquoted <id> is shell redirection.
		cmd.Stdin = strings.NewReader(block)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("%w: %s", err, out)
		}
	case "yaml", "yml":
		dec := yaml.NewDecoder(strings.NewReader(block))
		for {
			var value any
			err := dec.Decode(&value)
			if err == io.EOF {
				break
			}
			if err != nil {
				return err
			}
		}
	case "go":
		if page == "emerging-standards.md" && strings.HasSuffix(block, "{\n") {
			block += "}\n"
		} // quoted loop header
		if !strings.HasPrefix(block, "package ") {
			if !strings.HasPrefix(block, "func ") {
				block = "func example(){\n" + block + "\n}"
			}
			block = "package example\n" + block
		}
		_, err := parser.ParseFile(token.NewFileSet(), page, block, parser.AllErrors)
		return err
	case "json":
		return checkJSONExample(page, block)
	}
	return nil
}

// A few pages print a transcript or a field taken from a larger document.
// Keep the exceptions local to those pages and still parse the payloads.
func checkJSONExample(page, block string) error {
	switch page {
	case "extensibility.md":
		for _, part := range strings.Split(strings.TrimSpace(block), "\n\n") {
			part = strings.TrimSpace(strings.TrimLeft(part, "→←"))
			if !json.Valid([]byte(part)) {
				return fmt.Errorf("invalid JSON in exchange")
			}
		}
		return nil
	case "scim-source.md":
		if strings.Contains(block, "// Entra:") {
			for _, line := range strings.Split(strings.TrimSpace(block), "\n") {
				payload, _, _ := strings.Cut(line, "// Entra:")
				if !json.Valid([]byte(payload)) {
					return fmt.Errorf("invalid SCIM operation %q", line)
				}
			}
			return nil
		}
	case "shared-signals-receiver.md":
		if strings.HasPrefix(block, `"sub_id":`) {
			block = "{" + block + "}"
		}
	case "dpop.md":
		block = strings.TrimPrefix(block, "POST /oauth2/register\n")
	case "data-export.md":
		block = strings.NewReplacer("[ … ]", "[]", ", … }", " }").Replace(block)
	}
	var value any
	return json.Unmarshal([]byte(block), &value)
}

func TestBrokenExamplesAreRejected(t *testing.T) {
	for kind, block := range map[string]string{"sh": "signari version '", "json": "{} {}", "go": "if ok {", "yaml": "key: [foo"} {
		if checkExample("sample.md", kind, block) == nil {
			t.Errorf("accepted broken %s", kind)
		}
	}
}

// TestNginxForwardAuth runs these two fixed files against a test issuer.
// Treat guide text as data, never as configuration for a running process.
func TestNginxExamplesMatchTheRunningCheck(t *testing.T) {
	root := repoRoot(t)
	page := readRaw(t, filepath.Join(root, "docs/forward-auth.md"))
	fence := regexp.MustCompile("(?ms)^```nginx\\n(.*?)^```[ \\t]*$")
	blocks := fence.FindAllStringSubmatch(page, -1)
	files := []string{"nginx.conf", "nginx-own.conf"}
	if len(blocks) != len(files) {
		t.Fatalf("found %d nginx examples, expected %d", len(blocks), len(files))
	}
	normalize := func(config string) string {
		var directives []string
		for _, line := range strings.Split(config, "\n") {
			line = strings.TrimSpace(line)
			if line != "" && !strings.HasPrefix(line, "#") {
				directives = append(directives, line)
			}
		}
		return strings.Join(directives, "\n")
	}
	for i, name := range files {
		input := readRaw(t, filepath.Join(root, "engine/internal/httpapi/testdata", name))
		if normalize(blocks[i][1]) != normalize(input) {
			t.Errorf("forward-auth.md example %d differs from %s used by TestNginxForwardAuth", i+1, name)
		}
	}
}

// TestUMAOwnerDecisionsOverHTTPS runs fixed commands, substituting fresh
// identifiers. Keep the guide in step without executing Markdown.
func TestUMAGuideMatchesTheOwnerFlow(t *testing.T) {
	page := readRaw(t, filepath.Join(repoRoot(t), "docs/uma.md"))
	page = strings.ReplaceAll(page, "\\\n", " ")
	fence := regexp.MustCompile("(?ms)^```sh\\n(.*?)^```[ \\t]*$")
	var commands []string
	for _, block := range fence.FindAllStringSubmatch(page, -1) {
		for _, line := range strings.Split(strings.TrimSpace(block[1]), "\n") {
			commands = append(commands, strings.Join(strings.Fields(line), " "))
		}
	}
	expected := []string{
		"signari client set-grants -client-id '<id>' -grant-types urn:ietf:params:oauth:grant-type:uma-ticket",
		"signari client set-claims-redirects -client-id web -claims-redirect-uris https://app.example/uma/return",
		"signari uma settings -org '<id>' -owner-intervention -poll-interval 30s",
		"signari uma requests -org '<id>'",
		"signari uma approve -uma-request '<id>' -relation viewer",
		"signari uma deny -uma-request '<id>'",
	}
	if !slices.Equal(commands, expected) {
		t.Errorf("compare the UMA guide with TestUMAOwnerDecisionsOverHTTPS, got %q", commands)
	}
}

// TestKerberosDirectorySyncWithMIT runs these with a new organisation,
// realm and keytabs. Never execute commands taken from the guide.
func TestKerberosGuideMatchesTheDirectoryCheck(t *testing.T) {
	page := readRaw(t, filepath.Join(repoRoot(t), "docs/kerberos.md"))
	page = strings.ReplaceAll(page, "\\\n", " ")
	var commands []string
	for _, line := range strings.Split(page, "\n") {
		if strings.HasPrefix(line, "signari kerberos check ") ||
			strings.HasPrefix(line, "signari kerberos principals ") ||
			strings.HasPrefix(line, "signari kerberos sync ") {
			commands = append(commands, strings.Join(strings.Fields(line), " "))
		}
	}
	reader := "-realm EXAMPLE.COM -admin-principal reader/admin@EXAMPLE.COM -keytab reader.keytab"
	sync := "signari kerberos sync -org '<uuid>' " + reader
	if !slices.Equal(commands, []string{
		"signari kerberos check -keytab http.keytab -realm EXAMPLE.COM -spn HTTP/auth.example.com",
		"signari kerberos principals " + reader,
		sync, sync + " -apply",
	}) {
		t.Errorf("compare the Kerberos guide with TestKerberosDirectorySyncWithMIT, got %q", commands)
	}
}

// The listener test uses a temporary password file in place of the
// interactive prompt. Never pass a command from the guide to a shell.
func TestLDAPGuideMatchesTheClientCheck(t *testing.T) {
	page := readRaw(t, filepath.Join(repoRoot(t), "docs/ldap.md"))
	page = strings.Join(strings.Fields(strings.ReplaceAll(page, "\\\n", " ")), " ")
	for _, want := range []string{
		"LDAPTLS_CACERT=/path/to/ca.crt LDAPTLS_REQCERT=demand ldapsearch -x -LLL -H ldaps://ldap.example.com:636 " +
			"-D 'uid=reader,dc=example,dc=com' -W -b 'dc=example,dc=com' -E pr=500/noprompt '(objectClass=person)' uid",
		"ldap_bind: Server is unwilling to perform (53)",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("compare docs/ldap.md with TestOpenLDAPReadsSignariOverTLS, missing %q", want)
		}
	}
}

// Compare text only. The SSSD drill is fixed code run in a disposable VM.
// Only its loopback settings and the short cache times differ from the guide.
func TestSSSDExampleMatchesTheLinuxCheck(t *testing.T) {
	root := repoRoot(t)
	guide := readRaw(t, filepath.Join(root, "docs/ldap.md"))
	drill := readRaw(t, filepath.Join(root, "interop/sssd.sh"))
	section := func(body, start, end string) string {
		t.Helper()
		_, rest, ok := strings.Cut(body, start+"\n")
		block, _, closed := strings.Cut(rest, "\n"+end)
		if !ok || !closed {
			t.Fatalf("missing SSSD configuration after %q", start)
		}
		return strings.ReplaceAll(block, "\n\n", "\n")
	}
	got := section(guide, "```ini", "```")
	want := section(drill, "cat >sssd.conf <<CONF", "CONF")
	want = strings.NewReplacer(
		"[nss]\nmemcache_timeout = 0\nentry_negative_timeout = 1\n", "",
		"entry_cache_timeout = 3\n", "",
		"ldaps://127.0.0.1:1636", "ldaps://ldap.example.com:636",
		"$work/ca.pem", "/path/to/ca.crt",
		"$reader_pw", "REPLACE_WITH_READER_PASSWORD",
	).Replace(want)
	if got != want {
		t.Error("the SSSD example differs from the configuration tested by interop/sssd.sh")
	}
}

// The SP loads this configuration in a disposable VM. Treat the guide as data.
func TestShibbolethSigningExampleMatchesTheECPCheck(t *testing.T) {
	root := repoRoot(t)
	guide := readRaw(t, filepath.Join(root, "docs/saml.md"))
	drill := readRaw(t, filepath.Join(root, "interop/shibboleth.sh"))
	_, section, ok := strings.Cut(guide, "### Signing requests from Shibboleth")
	_, block, opened := strings.Cut(section, "```text\n")
	example, _, closed := strings.Cut(block, "\n```")
	if !ok || !opened || !closed || len(strings.Fields(example)) != 3 {
		t.Fatal("missing Shibboleth signing example")
	}
	for _, setting := range strings.Fields(example) {
		if !strings.Contains(drill, setting) {
			t.Errorf("Shibboleth check does not use %s", setting)
		}
	}
}

func TestShellExamplePlaceholders(t *testing.T) {
	if err := checkExample("sample.md", "sh", "signari client create -org <org-id>\n"); err == nil {
		t.Error("accepted a placeholder parsed as an incomplete redirection")
	}
	if err := checkExample("sample.md", "sh", "signari client create -org '<org-id>'\n"); err != nil {
		t.Fatal(err)
	}
}

// The commands are maintained separately from the workflow. A pull request
// can change a guide, but none of its text becomes executable input.
func TestFirstApplicationRunsWhatReadersSee(t *testing.T) {
	root := repoRoot(t)
	page := readRaw(t, filepath.Join(root, "docs/first-application.md"))
	job := readRaw(t, filepath.Join(root, ".github/workflows/quickstarts.yml"))
	normal := func(s string) string {
		return strings.Join(strings.Fields(strings.ReplaceAll(s, "\\\n", " ")), " ")
	}
	doc, ci := normal(page), normal(strings.ReplaceAll(job, "compose exec -T ", "compose exec "))
	for _, part := range []string{
		"docker compose --profile first-run --profile demo up -d demo",
		"docker compose --profile first-run --profile demo ps -a",
		"https://localhost:8099/readyz", "http://localhost:8097/login",
		"docker compose exec engine /signari client create -client-id my-first-app -name \"My first application\" -redirect http://localhost:8090/callback",
		"docker compose --profile first-run --profile demo up -d demo-express",
		"http://localhost:8091/login", "docker compose --profile first-run --profile demo down",
	} {
		if !strings.Contains(doc+" ", part+" ") && !strings.Contains(doc, "("+part+")") {
			t.Errorf("missing tutorial step %q", part)
		}
		if !strings.Contains(ci+" ", part+" ") && !strings.Contains(ci, part+")") {
			t.Errorf("missing live check for %q", part)
		}
	}
}
