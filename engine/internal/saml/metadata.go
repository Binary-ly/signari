package saml

import (
	"fmt"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"
)

const (
	nsMetadata = "urn:oasis:names:tc:SAML:2.0:metadata"
	nsDsig     = "http://www.w3.org/2000/09/xmldsig#"

	BindingSOAP     = "urn:oasis:names:tc:SAML:2.0:bindings:SOAP"
	BindingRedirect = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"
	BindingPOST     = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
)

// EntityID is this IdP's own entity id at a provider, which is also where its SAML
// endpoints are: the deployment's, or those of the organisation named. Derived, for the
// reason there is one function: a provider holds it to the issuer on every assertion and
// logout message, and two ways to spell it is how one of them comes to disagree.
func EntityID(issuer, endpointOrg string) string {
	if endpointOrg == "" {
		return issuer + "/saml"
	}
	return issuer + "/saml/org/" + endpointOrg
}

// MetadataInput is what the IdP publishes about itself.
type MetadataInput struct {
	EntityID string
	SSOURL   string
	SLOURL   string
	// ArtifactURL is the artifact resolution service, where a provider taking its
	// response by artifact fetches it over SOAP.
	ArtifactURL string
	// ECPURL is the SOAP sign-on service an ECP brings an AuthnRequest to.
	ECPURL string
	// Certificates, newest first. More than one is published DURING ROTATION so
	// service providers can accept both while they update -- which is the whole
	// reason rotation is survivable at all.
	Certificates [][]byte
	NameIDFormat string
	// WantAuthnRequestsSigned states whether this IdP requires the service
	// provider to sign its AuthnRequests. Per-provider in this implementation --
	// see the note in Metadata.
	WantAuthnRequestsSigned bool
}

// boolAttr renders an XML boolean. Written out rather than using strconv so the
// two spellings SAML allows ("true"/"1") never leak in inconsistently.
func boolAttr(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

// Metadata renders the IdP metadata document a service provider imports.
//
// # Why more than one certificate
//
// A service provider pins whatever it finds here. If we publish exactly one
// certificate and then rotate the key, every SP breaks at the moment of the
// switch, and each has to be updated by hand before it works again -- a
// coordinated outage across every integration at once.
//
// Publishing the incoming certificate ALONGSIDE the current one lets SPs pick
// up both before anything changes, so rotation becomes: publish, wait for SPs to
// refresh, switch. That is the difference between key rotation being routine and
// being something nobody ever does.
//
// The document is deliberately NOT signed. Metadata signing exists, is specified,
// and is verified by almost nothing in practice; it is also the wrong control
// here, because an SP that fetches this over HTTPS from our domain already has
// the guarantee a signature would give it.
func Metadata(in MetadataInput) (string, error) {
	doc := etree.NewDocument()
	doc.CreateProcInst("xml", `version="1.0" encoding="UTF-8"`)

	ed := doc.CreateElement("md:EntityDescriptor")
	ed.CreateAttr("xmlns:md", nsMetadata)
	ed.CreateAttr("xmlns:ds", nsDsig)
	ed.CreateAttr("entityID", in.EntityID)

	idp := ed.CreateElement("md:IDPSSODescriptor")
	idp.CreateAttr("protocolSupportEnumeration", "urn:oasis:names:tc:SAML:2.0:protocol")
	// This attribute is about the OTHER direction: whether we require the service
	// provider to sign the AuthnRequests it sends us. (What we do to assertions is
	// WantAssertionsSigned, which is the SP's declaration, not ours.)
	//
	// The requirement is configured per service provider, so a single document
	// cannot state it truthfully for everyone. The unparameterised metadata
	// reports the default -- false, what a newly registered provider gets -- and
	// `?sp=<entityID>` reports what is actually configured for that one.
	idp.CreateAttr("WantAuthnRequestsSigned", boolAttr(in.WantAuthnRequestsSigned))

	// SAML Metadata Profile for Algorithm Support. These preferences are
	// for messages we receive, independent of the key we use for assertions.
	// Without them Shibboleth SP 3.4.1 can fall back to SHA-1, which we refuse.
	ext := idp.CreateElement("md:Extensions")
	ext.CreateAttr("xmlns:alg", "urn:oasis:names:tc:SAML:metadata:algsupport")
	ext.CreateElement("alg:DigestMethod").CreateAttr("Algorithm", algSHA256)
	ext.CreateElement("alg:SigningMethod").CreateAttr("Algorithm", sigAlgRSASHA256)
	ec := ext.CreateElement("alg:SigningMethod")
	ec.CreateAttr("Algorithm", dsig.ECDSASHA256SignatureMethod)
	ec.CreateAttr("MinKeySize", "256")
	ec.CreateAttr("MaxKeySize", "256")

	for _, der := range in.Certificates {
		kd := idp.CreateElement("md:KeyDescriptor")
		kd.CreateAttr("use", "signing")
		ki := kd.CreateElement("ds:KeyInfo")
		xd := ki.CreateElement("ds:X509Data")
		xd.CreateElement("ds:X509Certificate").SetText(CertificateB64(der))
	}

	// Before the logout services, where the descriptor's schema puts it.
	if in.ArtifactURL != "" {
		ars := idp.CreateElement("md:ArtifactResolutionService")
		ars.CreateAttr("Binding", BindingSOAP)
		ars.CreateAttr("Location", in.ArtifactURL)
		ars.CreateAttr("index", fmt.Sprint(ArtifactIndex))
		ars.CreateAttr("isDefault", "true")
	}

	if in.SLOURL != "" {
		sloBindings := []string{BindingRedirect, BindingPOST}
		if in.ArtifactURL != "" {
			// A logout message may come and go by artifact too.
			sloBindings = append(sloBindings, BindingArtifact)
		}
		for _, b := range sloBindings {
			slo := idp.CreateElement("md:SingleLogoutService")
			slo.CreateAttr("Binding", b)
			slo.CreateAttr("Location", in.SLOURL)
		}
	}

	format := in.NameIDFormat
	if format == "" {
		format = NameIDFormatPersistent
	}
	idp.CreateElement("md:NameIDFormat").SetText(format)

	ssoBindings := []string{BindingRedirect, BindingPOST}
	if in.ArtifactURL != "" {
		// A request may come by artifact too, fetched from the provider's own
		// resolution service (8.08, saml-bindings-2.0-os lines 1188-1191).
		ssoBindings = append(ssoBindings, BindingArtifact)
	}
	for _, b := range ssoBindings {
		sso := idp.CreateElement("md:SingleSignOnService")
		sso.CreateAttr("Binding", b)
		sso.CreateAttr("Location", in.SSOURL)
	}
	if in.ECPURL != "" {
		sso := idp.CreateElement("md:SingleSignOnService")
		sso.CreateAttr("Binding", BindingSOAP)
		sso.CreateAttr("Location", in.ECPURL)
	}

	// Indentation is safe here, unlike in a signed assertion: nothing computes a
	// digest over this document, and an operator reads it by eye when an SP
	// import goes wrong.
	doc.Indent(2)
	return doc.WriteToString()
}
