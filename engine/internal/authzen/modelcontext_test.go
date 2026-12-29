package authzen

import (
	"strings"
	"testing"
)

func TestContextRequirementInModelExamples(t *testing.T) {
	const text = `types:
  document:
    relations: {viewer: []}
    permissions: {read: [viewer]}
    require:
      read:
        asserted:
          context: {purpose: [reporting]}
tests:
  - subject: user:alice
    action: read
    resource: document:42
    relations: [viewer]
    context: {purpose: reporting}
    allow: true
  - subject: user:alice
    action: read
    resource: document:42
    relations: [viewer]
    allow: false
`
	if _, err := ParseModel([]byte(text)); err != nil {
		t.Fatal(err)
	}
	// Invalid rules must fail at validation, even without an example that
	// would also fail at evaluation.
	model, _, _ := strings.Cut(text, "tests:")
	for _, broken := range []string{
		strings.Replace(text, "purpose: reporting", "purpose: other", 1),
		strings.Replace(model, "purpose: [reporting]", "purpose: []", 1),
		strings.Replace(model, "context: {purpose: [reporting]}", "resource: {level: [open]}\n          context: {purpose: []}", 1),
	} {
		if _, err := ParseModel([]byte(broken)); err == nil {
			t.Error("a mismatched or empty context requirement passed")
		}
	}
}

func TestModelExampleServiceHasNoHumanSession(t *testing.T) {
	const input = `types:
  document:
    relations: {reader: []}
    permissions: {read: [reader]}
    require:
      read: {mfa: true}
tests:
  - subject: service:billing
    action: read
    resource: document:42
    relations: [reader]
    mfa: true
    allow: false
`
	if _, err := ParseModel([]byte(input)); err != nil {
		t.Fatal(err)
	}
}
