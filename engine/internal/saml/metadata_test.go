package saml

import (
	"encoding/xml"
	"slices"
	"strings"
	"testing"
)

func TestMetadataIsWellFormedAndComplete(t *testing.T) {
	_, certDER := testSigner(t)
	out, err := Metadata(MetadataInput{
		EntityID:     "https://auth.example.com/saml",
		SSOURL:       "https://auth.example.com/saml/sso",
		SLOURL:       "https://auth.example.com/saml/slo",
		Certificates: [][]byte{certDER},
	})
	if err != nil {
		t.Fatal(err)
	}

	// It must PARSE. Metadata a service provider cannot read is the most common
	// first-contact failure, and it is trivially checkable.
	var probe struct{}
	if err := xml.Unmarshal([]byte(out), &probe); err != nil {
		t.Fatalf("metadata is not well-formed XML: %v\n%s", err, out)
	}

	for _, want := range []string{
		`entityID="https://auth.example.com/saml"`,
		`<md:IDPSSODescriptor`,
		`<ds:X509Certificate>`,
		`Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"`,
		`Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"`,
		`Location="https://auth.example.com/saml/sso"`,
		`<md:SingleLogoutService`,
		`nameid-format:persistent`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("metadata is missing %s", want)
		}
	}
}

// TestMetadataPublishesEveryCertificate is what makes key rotation survivable:
// service providers must be able to pick up the next certificate BEFORE it
// starts being used, or every integration breaks at the moment of the switch.
func TestMetadataPublishesEveryCertificate(t *testing.T) {
	_, a := testSigner(t)
	_, b := testSigner(t)
	out, err := Metadata(MetadataInput{
		EntityID:     "https://auth.example.com/saml",
		SSOURL:       "https://auth.example.com/saml/sso",
		Certificates: [][]byte{a, b},
	})
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(out, "<ds:X509Certificate>"); n != 2 {
		t.Errorf("published %d certificates, want 2: an SP cannot pre-load the "+
			"incoming key, so rotation would break every integration at once", n)
	}
}

func TestMetadataOmitsLogoutWhenThereIsNone(t *testing.T) {
	_, certDER := testSigner(t)
	out, _ := Metadata(MetadataInput{
		EntityID:     "https://auth.example.com/saml",
		SSOURL:       "https://auth.example.com/saml/sso",
		Certificates: [][]byte{certDER},
	})
	if strings.Contains(out, "SingleLogoutService") {
		t.Error("advertised a logout endpoint that does not exist; an SP would call it " +
			"and fail -- the same 'advertise only what works' rule as OIDC discovery")
	}
}

// Without algorithm preferences Shibboleth SP 3.4.1 selected RSA-SHA1
// for a signed request sent by artifact. Check the namespace and the
// position of Extensions too. A well-formed but misplaced hint is ignored.
func TestMetadataAdvertisesSupportedRequestSignatures(t *testing.T) {
	_, cert := testSigner(t)
	out, err := Metadata(MetadataInput{
		EntityID:     "https://auth.example.com/saml",
		SSOURL:       "https://auth.example.com/saml/sso",
		Certificates: [][]byte{cert},
	})
	if err != nil {
		t.Fatal(err)
	}
	const alg = "urn:oasis:names:tc:SAML:metadata:algsupport"
	type method struct {
		XMLName   xml.Name
		Algorithm string `xml:"Algorithm,attr"`
		Min       string `xml:"MinKeySize,attr"`
		Max       string `xml:"MaxKeySize,attr"`
	}
	var doc struct {
		Role struct {
			Children []struct {
				XMLName xml.Name
				Methods []method `xml:",any"`
			} `xml:",any"`
		} `xml:"urn:oasis:names:tc:SAML:2.0:metadata IDPSSODescriptor"`
	}
	if err := xml.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Role.Children) < 2 || doc.Role.Children[0].XMLName != (xml.Name{Space: nsMetadata, Local: "Extensions"}) ||
		doc.Role.Children[1].XMLName.Local != "KeyDescriptor" {
		t.Fatal("missing IdP role extensions before the signing key")
	}
	want := []method{
		{XMLName: xml.Name{Space: alg, Local: "DigestMethod"}, Algorithm: "http://www.w3.org/2001/04/xmlenc#sha256"},
		{XMLName: xml.Name{Space: alg, Local: "SigningMethod"}, Algorithm: "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"},
		{XMLName: xml.Name{Space: alg, Local: "SigningMethod"}, Algorithm: "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256", Min: "256", Max: "256"},
	}
	if got := doc.Role.Children[0].Methods; !slices.Equal(got, want) {
		t.Fatalf("advertised request algorithms = %+v, want %+v", got, want)
	}
}
