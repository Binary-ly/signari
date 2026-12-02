package main

import (
	"context"
	"crypto/fips140"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// impPSKCSealed is Figure 6 of RFC 6030: an HOTP token of eight digits, serial
// 987654321, its seed sealed under the key 12345678901234567890123456789012.
const impPSKCSealed = `<?xml version="1.0" encoding="UTF-8"?>
<KeyContainer Version="1.0"
    xmlns="urn:ietf:params:xml:ns:keyprov:pskc"
    xmlns:ds="http://www.w3.org/2000/09/xmldsig#"
    xmlns:xenc="http://www.w3.org/2001/04/xmlenc#">
    <EncryptionKey>
        <ds:KeyName>Pre-shared-key</ds:KeyName>
    </EncryptionKey>
    <MACMethod Algorithm="http://www.w3.org/2000/09/xmldsig#hmac-sha1">
        <MACKey>
            <xenc:EncryptionMethod
            Algorithm="http://www.w3.org/2001/04/xmlenc#aes128-cbc"/>
            <xenc:CipherData>
                <xenc:CipherValue>
    ESIzRFVmd4iZABEiM0RVZgKn6WjLaTC1sbeBMSvIhRejN9vJa2BOlSaMrR7I5wSX
                </xenc:CipherValue>
            </xenc:CipherData>
        </MACKey>
    </MACMethod>
    <KeyPackage>
        <DeviceInfo>
            <Manufacturer>Manufacturer</Manufacturer>
            <SerialNo>987654321</SerialNo>
        </DeviceInfo>
        <CryptoModuleInfo>
            <Id>CM_ID_001</Id>
        </CryptoModuleInfo>
        <Key Id="12345678"
            Algorithm="urn:ietf:params:xml:ns:keyprov:pskc:hotp">
            <Issuer>Issuer</Issuer>
            <AlgorithmParameters>
                <ResponseFormat Length="8" Encoding="DECIMAL"/>
            </AlgorithmParameters>
            <Data>
                <Secret>
                    <EncryptedValue>
                        <xenc:EncryptionMethod
            Algorithm="http://www.w3.org/2001/04/xmlenc#aes128-cbc"/>
                        <xenc:CipherData>
                            <xenc:CipherValue>
    AAECAwQFBgcICQoLDA0OD+cIHItlB3Wra1DUpxVvOx2lef1VmNPCMl8jwZqIUqGv
                            </xenc:CipherValue>
                        </xenc:CipherData>
                    </EncryptedValue>
                    <ValueMAC>Su+NvtQfmvfJzF6bmQiJqoLRExc=
                    </ValueMAC>
                </Secret>
                <Counter>
                    <PlainValue>0</PlainValue>
                </Counter>
            </Data>
        </Key>
    </KeyPackage>
</KeyContainer>`

// A vendor's tokens sometimes come sealed, with the key in a second file. An
// operator gives one plain token to a person, then previews the sealed file
// with its key, which proves the codes and stores nothing, then applies it,
// which replaces the token the person had and says so. A key file that is not
// hex, a token file that is not there and one that is not PSKC are refused
// before anybody's token changes.
//
// The seed is the RFC 4226 test seed, whose six-digit codes start 755224,
// 287082 and eight-digit ones 84755224, 94287082.
func TestImportPSKCOpensASealedFileAndReplacesATokenSomebodyHeld(t *testing.T) {
	dsn, db := impDB(t)
	if os.Getenv("SIGNARI_ROOT_KEY") == "" {
		t.Setenv("SIGNARI_ROOT_KEY", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
	}
	org := impOrg(t, db, "PSKC import")
	ada := fmt.Sprintf("ada-%d@pskc.test", time.Now().UnixNano())
	if _, err := db.Exec(context.Background(), `INSERT INTO core.users (org_id, email, user_handle)
		VALUES ($1::uuid, $2, decode(md5(gen_random_uuid()::text)||md5(gen_random_uuid()::text)||
		        md5(gen_random_uuid()::text)||md5(gen_random_uuid()::text),'hex'))`, org, ada); err != nil {
		t.Fatal(err)
	}
	token := func() (digits int, counter int64) {
		t.Helper()
		if err := db.QueryRow(context.Background(), `SELECT c.digits, c.last_used_counter FROM core.totp_credentials c
			JOIN core.users u ON u.id = c.user_id WHERE u.org_id = $1::uuid AND u.email = $2
			AND c.kind = 'hotp' AND c.confirmed_at IS NOT NULL`, org, ada).Scan(&digits, &counter); err != nil {
			return 0, -1
		}
		return digits, counter
	}
	plain := impWrite(t, "plain.xml", `<KeyContainer Version="1.0" xmlns="urn:ietf:params:xml:ns:keyprov:pskc">`+
		`<KeyPackage><DeviceInfo><SerialNo>A1</SerialNo></DeviceInfo><Key Id="k1" `+
		`Algorithm="urn:ietf:params:xml:ns:keyprov:pskc:hotp"><AlgorithmParameters><ResponseFormat Length="6" `+
		`Encoding="DECIMAL"/></AlgorithmParameters><Data><Secret><PlainValue>MTIzNDU2Nzg5MDEyMzQ1Njc4OTA=`+
		`</PlainValue></Secret><Counter><PlainValue>0</PlainValue></Counter></Data></Key></KeyPackage></KeyContainer>`)
	sealed := impWrite(t, "sealed.xml", impPSKCSealed)
	key := impWrite(t, "key.hex", "12345678901234567890123456789012\n")
	plainWho := impWrite(t, "plain.csv", "A1,"+ada+",755224,287082\n")
	sealedWho := impWrite(t, "sealed.csv", "987654321,"+ada+",84755224,94287082\n")
	pskc := func(file, who string, more ...string) []string {
		return impArgs([]string{"import", "pskc", "-dsn", dsn, "-org", org, "-file", file, "-assignments", who}, more...)
	}

	if _, err := impRun(t, pskc(sealed, sealedWho, "-key-file", impWrite(t, "key.txt", "not hex at all"))...); err == nil ||
		!strings.Contains(err.Error(), "-key-file is hex") {
		t.Errorf("a key file that is not hex: %v", err)
	}
	if _, err := impRun(t, pskc(sealed, sealedWho, "-key-file", filepath.Join(t.TempDir(), "missing.hex"))...); err == nil {
		t.Error("a key file that is not there was read")
	}
	if _, err := impRun(t, pskc(filepath.Join(t.TempDir(), "missing.xml"), plainWho, "-apply")...); err == nil {
		t.Error("a token file that is not there was imported")
	}
	if _, err := impRun(t, pskc(impWrite(t, "notes.txt", "not xml at all"), plainWho, "-apply")...); err == nil {
		t.Error("a file that is not PSKC was imported")
	}
	if _, err := impRun(t, pskc(plain, filepath.Join(t.TempDir(), "missing.csv"), "-apply")...); err == nil {
		t.Error("an assignments file that is not there was read")
	}
	if digits, _ := token(); digits != 0 {
		t.Fatalf("a refused run left ada a token of %d digits", digits)
	}

	out, err := impRun(t, pskc(plain, plainWho, "-apply")...)
	if err != nil {
		t.Fatalf("the plain token: %v\n%s", err, out)
	}
	impWant(t, "the plain token", out, "A1  "+ada+"  assigned\n", "1 of 1 tokens in the file proved, 0 refused",
		"Delete the file and its key")
	if digits, _ := token(); digits != 6 {
		t.Fatalf("after the plain token ada holds one of %d digits, want 6", digits)
	}

	// The module refuses the HMAC-SHA1 the RFC's file is sealed with.
	if fips140.Enforced() {
		if _, err := impRun(t, pskc(sealed, sealedWho, "-key-file", key)...); err == nil {
			t.Error("under the FIPS module a file sealed with HMAC-SHA1 was opened")
		}
		return
	}
	out, err = impRun(t, pskc(sealed, sealedWho, "-key-file", key)...)
	if err != nil {
		t.Fatalf("the sealed file's preview: %v\n%s", err, out)
	}
	impWant(t, "the preview", out, "987654321  "+ada+"  proved", "preview only: nothing was changed")
	if digits, _ := token(); digits != 6 {
		t.Fatalf("the preview changed ada's token to one of %d digits", digits)
	}
	out, err = impRun(t, pskc(sealed, sealedWho, "-key-file", key, "-apply")...)
	if err != nil {
		t.Fatalf("the sealed file: %v\n%s", err, out)
	}
	impWant(t, "the sealed file", out, "987654321  "+ada+"  assigned, replacing the one they had")
	if digits, counter := token(); digits != 8 || counter != 1 {
		t.Errorf("ada holds a token of %d digits at counter %d; want the sealed one's 8, its second code spent",
			digits, counter)
	}
	if got := impCount(t, db, `SELECT count(*) FROM core.audit_events WHERE org_id = $1::uuid
		AND event_type = 'mfa.otp_token_assigned' AND detail->>'via' = 'pskc' AND detail->>'replaced' = 'true'`,
		org); got != 1 {
		t.Errorf("%d replacements on the record, want 1", got)
	}
}
