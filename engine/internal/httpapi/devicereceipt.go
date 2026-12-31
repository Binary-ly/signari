package httpapi

import (
	"encoding/base64"
	"encoding/json"
	"net/url"

	"signari.dev/engine/internal/oauth"
	"signari.dev/engine/internal/store"
)

// A receipt says the account already spent an attempt on this code.
// It confers no authority to approve. Session, CSRF, pending state,
// organisation and access policy are checked on the decision request.
const deviceReceiptContext = "signari device verification form v1"

type deviceReceipt struct {
	Issuer, Org, User, Session string
	Request, Client, Code      string
	Expires                    int64
}

func (s *Server) deviceReceipt(d *store.DeviceAuthorization, code, sid, user string) (string, error) {
	raw, err := json.Marshal(deviceReceipt{
		Issuer: s.cfg.Issuer, Org: d.OrgID, User: user, Session: sid,
		Request: d.ID, Client: d.ClientID, Code: oauth.NormalizeUserCode(code),
		Expires: d.ExpiresAt.UnixMicro(),
	})
	if err != nil {
		return "", err
	}
	sealed, err := s.cfg.Root.Seal(raw, deviceReceiptContext)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(sealed), nil
}

func (s *Server) readDeviceReceipt(form url.Values, sid, user, org string) *deviceReceipt {
	if s.cfg.Root == nil || len(form["device_receipt"]) != 1 ||
		len(form["decision"]) != 1 || len(form["user_code"]) != 1 {
		return nil
	}
	if action := form.Get("decision"); action != "approve" && action != "deny" {
		return nil
	}
	encoded := form.Get("device_receipt")
	if len(encoded) == 0 || len(encoded) > 4096 {
		return nil
	}
	sealed, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err != nil {
		return nil
	}
	raw, err := s.cfg.Root.Open(sealed, deviceReceiptContext)
	if err != nil {
		return nil
	}
	var receipt deviceReceipt
	if json.Unmarshal(raw, &receipt) != nil ||
		receipt.Issuer != s.cfg.Issuer || receipt.Org != org ||
		receipt.User != user || receipt.Session != sid ||
		receipt.Code != oauth.NormalizeUserCode(form.Get("user_code")) ||
		receipt.Request == "" || receipt.Client == "" ||
		s.now().UnixMicro() >= receipt.Expires {
		return nil
	}
	return &receipt
}
