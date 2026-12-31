package httpapi

import (
	"context"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"signari.dev/engine/internal/audit"
	"signari.dev/engine/internal/store"
)

// Turning a verified client certificate into a user.
//
// The TLS layer has already proved two things by the time this runs: the
// certificate chains to a configured authority, and the supplicant holds its
// private key. Neither says who the person is or whether they may still be
// here, and those are different questions:
//
//	chains to our CA   the certificate is genuine
//	names a live user  the person still works here
//
// A certificate is valid until it expires or is revoked, and a deactivated
// employee's certificate stays cryptographically perfect for as long as it has
// left to run. Checking the account status is what makes deprovisioning work at
// the network door as well as at the login page.

// EAPCertAuthenticator maps a certificate to a username.
type EAPCertAuthenticator struct {
	db    *pgxpool.Pool
	orgID string
	// identityFrom names which part of the certificate carries the identity.
	identityFrom string
}

// NewEAPCertAuthenticator builds the mapping used by the RADIUS listener.
//
// identityFrom is "cn", "email" or "upn":
//
//	cn     the subject common name, what most internal PKI puts a username in
//	email  an rfc822Name in the subject alternative name
//	upn    the Microsoft userPrincipalName SAN, which is what AD-issued
//	       certificates carry and what an AD-joined laptop presents
func NewEAPCertAuthenticator(db *pgxpool.Pool, orgID, identityFrom string) (*EAPCertAuthenticator, error) {
	// Only an omitted setting selects the default. A misspelt field must
	// never cause a display name to be treated as a login identifier.
	switch identityFrom {
	case "":
		identityFrom = "cn"
	case "cn", "email", "upn":
	default:
		return nil, errors.New("the certificate identity field must be cn, email or upn")
	}
	return &EAPCertAuthenticator{db: db, orgID: orgID, identityFrom: identityFrom}, nil
}

// AuthenticateCertificate returns the username a certificate represents.
//
// Every outcome is audited, by subject when there is an account. The
// listener logged the username until 3.07 and nothing else recorded a
// certificate sign-in, so who had joined the network was in a log erasure
// never reaches and nowhere else. The certificate is named by its serial.
func (a *EAPCertAuthenticator) AuthenticateCertificate(cert *x509.Certificate) (string, error) {
	// A short deadline: an access point retransmits, and a slow answer here
	// becomes a supplicant retry rather than a login.
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	serial := cert.SerialNumber.String()
	failed := func(userID, reason string) {
		a.audit(ctx, audit.Event{Type: audit.EventLoginFailed, OrgID: a.orgID, SubjectID: userID,
			Detail: map[string]any{"via": "eap-tls", "reason": reason, "certificate_serial": serial}})
	}

	identity, err := a.identity(cert)
	if err != nil {
		failed("", "no_identity")
		return "", err
	}

	var userID, status string
	err = a.db.QueryRow(ctx, `
		SELECT id::text,
		       -- An account of a suspended organisation is refused as an
		       -- inactive one is.
		       CASE WHEN `+store.OrgInService("org_id")+` THEN status ELSE 'org_suspended' END
		FROM core.users
		WHERE org_id = $1::uuid
		  AND (email_fold = lower($2) OR username_fold = lower($2))`,
		a.orgID, identity).Scan(&userID, &status)
	// The supplicant is told nothing either way; the distinction belongs in
	// the log, which says it without the certificate's address or name: the
	// subject id when there is an account, nothing when there is none.
	if errors.Is(err, pgx.ErrNoRows) {
		failed("", "unknown_user")
		return "", fmt.Errorf("no account in this organisation matches the certificate's identity")
	}
	if err != nil {
		return "", fmt.Errorf("looking up the certificate's account: %w", err)
	}
	if status != "active" {
		// The certificate is still cryptographically valid. That is precisely
		// why this check exists: revoking a certificate requires a CRL or OCSP
		// the access point may never consult, while deactivating the account
		// takes effect at the next association.
		failed(userID, "inactive")
		return "", fmt.Errorf("the certificate's account, subject %s, is %s", userID, status)
	}
	a.audit(ctx, audit.Event{Type: audit.EventLoginSucceeded, OrgID: a.orgID, SubjectID: userID,
		Detail: map[string]any{"via": "eap-tls", "certificate_serial": serial}})
	return identity, nil
}

// audit writes one outcome in its own transaction: a certificate sign-in has
// none to join, and a failure to record must not turn the decision into an
// error, since it is already made.
func (a *EAPCertAuthenticator) audit(ctx context.Context, e audit.Event) {
	tx, err := a.db.Begin(ctx)
	if err != nil {
		slog.Error("auditing an EAP-TLS sign-in", "event", e.Type, "err", err)
		return
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := audit.Write(ctx, tx, e); err != nil {
		slog.Error("auditing an EAP-TLS sign-in", "event", e.Type, "err", err)
		return
	}
	if err := tx.Commit(ctx); err != nil {
		slog.Error("committing an EAP-TLS sign-in audit", "event", e.Type, "err", err)
	}
}

// identity reads the configured field out of the certificate.
func (a *EAPCertAuthenticator) identity(cert *x509.Certificate) (string, error) {
	switch a.identityFrom {
	case "email":
		if len(cert.EmailAddresses) == 0 {
			return "", fmt.Errorf("this certificate has no email address in its " +
				"subject alternative name, and this listener is configured to " +
				"identify users by one")
		}
		return strings.TrimSpace(cert.EmailAddresses[0]), nil

	case "upn":
		upn, ok := upnFromSAN(cert)
		if !ok {
			return "", errors.New("the certificate needs exactly one usable userPrincipalName")
		}
		return upn, nil

	case "cn":
		cn := strings.TrimSpace(cert.Subject.CommonName)
		if cn == "" {
			return "", fmt.Errorf("this certificate has an empty subject common name")
		}
		return cn, nil
	default:
		return "", errors.New("unknown certificate identity field")
	}
}

// crypto/x509 leaves otherName entries in the raw SAN extension. Follow
// GeneralNames (RFC 5280 section 4.2.1.6) and Microsoft's MS-WCCE
// szOID_NT_PRINCIPAL_NAME. A match must be one complete otherName.
func upnFromSAN(cert *x509.Certificate) (string, bool) {
	for _, ext := range cert.Extensions {
		if ext.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 17}) {
			return scanUPN(ext.Value)
		}
	}
	return "", false
}

func scanUPN(der []byte) (string, bool) {
	var names []asn1.RawValue
	if rest, err := asn1.Unmarshal(der, &names); err != nil || len(rest) != 0 {
		return "", false
	}
	var upn string
	for _, name := range names {
		if name.Class != asn1.ClassContextSpecific || name.Tag != 0 {
			continue
		}
		var id asn1.ObjectIdentifier
		value, err := asn1.Unmarshal(name.Bytes, &id)
		if err != nil || !name.IsCompound {
			return "", false
		}
		if !id.Equal(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 20, 2, 3}) {
			continue
		}

		// otherName.value is explicitly tagged [0]. Accept UTF8String and
		// the IA5String form supported by existing installations. Never
		// select between multiple principals by certificate order.
		var wrapper asn1.RawValue
		rest, err := asn1.Unmarshal(value, &wrapper)
		if err != nil || len(rest) != 0 || upn != "" || !wrapper.IsCompound ||
			wrapper.Class != asn1.ClassContextSpecific || wrapper.Tag != 0 {
			return "", false
		}
		b := wrapper.Bytes
		if len(b) == 0 || (b[0] != asn1.TagUTF8String && b[0] != asn1.TagIA5String) {
			return "", false
		}
		if rest, err := asn1.Unmarshal(b, &upn); err != nil || len(rest) != 0 {
			return "", false
		}
		upn = strings.TrimSpace(upn)
		if upn == "" {
			return "", false
		}
	}
	return upn, upn != ""
}
