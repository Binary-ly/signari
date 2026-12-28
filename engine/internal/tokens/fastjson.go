package tokens

import (
	"strconv"
	"sync"
)

var jsonBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 0, 2048)
		return &b
	},
}

func getJSONBuf() *[]byte {
	bp := jsonBufPool.Get().(*[]byte)
	*bp = (*bp)[:0]
	return bp
}

func putJSONBuf(bp *[]byte) {
	if cap(*bp) <= 32768 {
		*bp = (*bp)[:0]
		jsonBufPool.Put(bp)
	}
}

func isSimpleJSONText(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c >= 0x80 || c == '"' || c == '\\' || c == '<' || c == '>' || c == '&' {
			return false
		}
	}
	return true
}

func appendSimpleJSONStr(dst []byte, s string) ([]byte, bool) {
	if !isSimpleJSONText(s) {
		return nil, false
	}
	dst = append(dst, '"')
	dst = append(dst, s...)
	dst = append(dst, '"')
	return dst, true
}

func appendSimpleStringField(dst []byte, first *bool, name, val string) ([]byte, bool) {
	if val == "" {
		return dst, true
	}
	if !*first {
		dst = append(dst, ',')
	}
	*first = false
	dst = append(dst, '"')
	dst = append(dst, name...)
	dst = append(dst, `":`...)
	return appendSimpleJSONStr(dst, val)
}

func appendBoolPtrField(dst []byte, first *bool, name string, val *bool) []byte {
	if val == nil {
		return dst
	}
	if !*first {
		dst = append(dst, ',')
	}
	*first = false
	dst = append(dst, '"')
	dst = append(dst, name...)
	if *val {
		return append(dst, `":true`...)
	}
	return append(dst, `":false`...)
}

func appendInt64Field(dst []byte, first *bool, name string, val int64) []byte {
	if val == 0 {
		return dst
	}
	if !*first {
		dst = append(dst, ',')
	}
	*first = false
	dst = append(dst, '"')
	dst = append(dst, name...)
	dst = append(dst, `":`...)
	return strconv.AppendInt(dst, val, 10)
}

func appendStringSliceField(dst []byte, first *bool, name string, vals []string, omitempty bool) ([]byte, bool) {
	if omitempty && len(vals) == 0 {
		return dst, true
	}
	if !*first {
		dst = append(dst, ',')
	}
	*first = false
	dst = append(dst, '"')
	dst = append(dst, name...)
	dst = append(dst, `":`...)
	if vals == nil {
		return append(dst, "null"...), true
	}
	dst = append(dst, '[')
	for i, v := range vals {
		if i > 0 {
			dst = append(dst, ',')
		}
		var ok bool
		dst, ok = appendSimpleJSONStr(dst, v)
		if !ok {
			return nil, false
		}
	}
	return append(dst, ']'), true
}

func appendIdentityClaimsFields(dst []byte, first *bool, c IdentityClaims) ([]byte, bool) {
	if c.Address != nil {
		return nil, false
	}
	var ok bool
	if dst, ok = appendSimpleStringField(dst, first, "email", c.Email); !ok {
		return nil, false
	}
	dst = appendBoolPtrField(dst, first, "email_verified", c.EmailVerified)
	if dst, ok = appendSimpleStringField(dst, first, "name", c.Name); !ok {
		return nil, false
	}
	if dst, ok = appendSimpleStringField(dst, first, "given_name", c.GivenName); !ok {
		return nil, false
	}
	if dst, ok = appendSimpleStringField(dst, first, "family_name", c.FamilyName); !ok {
		return nil, false
	}
	if dst, ok = appendSimpleStringField(dst, first, "middle_name", c.MiddleName); !ok {
		return nil, false
	}
	if dst, ok = appendSimpleStringField(dst, first, "nickname", c.Nickname); !ok {
		return nil, false
	}
	if dst, ok = appendSimpleStringField(dst, first, "preferred_username", c.Username); !ok {
		return nil, false
	}
	if dst, ok = appendSimpleStringField(dst, first, "profile", c.Profile); !ok {
		return nil, false
	}
	if dst, ok = appendSimpleStringField(dst, first, "picture", c.Picture); !ok {
		return nil, false
	}
	if dst, ok = appendSimpleStringField(dst, first, "website", c.Website); !ok {
		return nil, false
	}
	if dst, ok = appendSimpleStringField(dst, first, "gender", c.Gender); !ok {
		return nil, false
	}
	if dst, ok = appendSimpleStringField(dst, first, "birthdate", c.Birthdate); !ok {
		return nil, false
	}
	if dst, ok = appendSimpleStringField(dst, first, "zoneinfo", c.Zoneinfo); !ok {
		return nil, false
	}
	if dst, ok = appendSimpleStringField(dst, first, "locale", c.Locale); !ok {
		return nil, false
	}
	dst = appendInt64Field(dst, first, "updated_at", c.UpdatedAt)
	if dst, ok = appendSimpleStringField(dst, first, "phone_number", c.PhoneNumber); !ok {
		return nil, false
	}
	dst = appendBoolPtrField(dst, first, "phone_number_verified", c.PhoneNumberVerified)
	return dst, true
}

// AppendUserinfoJSON appends a standard JSON object carrying sub and the
// released IdentityClaims without reflection. Returns false when Address is
// present or any string requires full JSON escaping so callers can fall back.
func (c IdentityClaims) AppendUserinfoJSON(dst []byte, sub string) ([]byte, bool) {
	if c.Address != nil {
		return nil, false
	}
	dst = append(dst, `{"sub":`...)
	var ok bool
	if dst, ok = appendSimpleJSONStr(dst, sub); !ok {
		return nil, false
	}
	first := false
	if dst, ok = appendIdentityClaimsFields(dst, &first, c); !ok {
		return nil, false
	}
	dst = append(dst, "}\n"...)
	return dst, true
}

func appendAccessTokenClaimsJSON(dst []byte, c AccessTokenClaims) ([]byte, bool) {
	if len(c.Extra) > 0 || len(c.MayAct) > 0 || c.Act != nil || len(c.AuthorizationDetails) > 0 {
		return nil, false
	}
	dst = append(dst, `{"iss":`...)
	var ok bool
	if dst, ok = appendSimpleJSONStr(dst, c.Issuer); !ok {
		return nil, false
	}
	dst = append(dst, `,"sub":`...)
	if dst, ok = appendSimpleJSONStr(dst, c.Subject); !ok {
		return nil, false
	}
	first := false
	if dst, ok = appendStringSliceField(dst, &first, "aud", c.Audience, false); !ok {
		return nil, false
	}
	dst = append(dst, `,"exp":`...)
	dst = strconv.AppendInt(dst, c.Expiry, 10)
	dst = append(dst, `,"iat":`...)
	dst = strconv.AppendInt(dst, c.IssuedAt, 10)
	dst = append(dst, `,"jti":`...)
	if dst, ok = appendSimpleJSONStr(dst, c.JTI); !ok {
		return nil, false
	}
	dst = append(dst, `,"client_id":`...)
	if dst, ok = appendSimpleJSONStr(dst, c.ClientID); !ok {
		return nil, false
	}
	if dst, ok = appendSimpleStringField(dst, &first, "scope", c.Scope); !ok {
		return nil, false
	}
	if dst, ok = appendSimpleStringField(dst, &first, "sid", c.SessionID); !ok {
		return nil, false
	}
	if dst, ok = appendSimpleStringField(dst, &first, "acr", c.ACR); !ok {
		return nil, false
	}
	dst = appendInt64Field(dst, &first, "auth_time", c.AuthTime)
	if c.Cnf != nil {
		dst = append(dst, `,"cnf":{`...)
		cnfFirst := true
		if dst, ok = appendSimpleStringField(dst, &cnfFirst, "jkt", c.Cnf.JKT); !ok {
			return nil, false
		}
		if dst, ok = appendSimpleStringField(dst, &cnfFirst, "x5t#S256", c.Cnf.X5TS256); !ok {
			return nil, false
		}
		dst = append(dst, '}')
	}
	if dst, ok = appendSimpleStringField(dst, &first, "gid", c.GrantID); !ok {
		return nil, false
	}
	dst = append(dst, '}')
	return dst, true
}

func appendIDTokenClaimsJSON(dst []byte, c IDTokenClaims) ([]byte, bool) {
	if len(c.Extra) > 0 || c.Actor != nil || c.Address != nil {
		return nil, false
	}
	dst = append(dst, `{"iss":`...)
	var ok bool
	if dst, ok = appendSimpleJSONStr(dst, c.Issuer); !ok {
		return nil, false
	}
	dst = append(dst, `,"sub":`...)
	if dst, ok = appendSimpleJSONStr(dst, c.Subject); !ok {
		return nil, false
	}
	dst = append(dst, `,"aud":`...)
	if dst, ok = appendSimpleJSONStr(dst, c.Audience); !ok {
		return nil, false
	}
	dst = append(dst, `,"exp":`...)
	dst = strconv.AppendInt(dst, c.Expiry, 10)
	dst = append(dst, `,"iat":`...)
	dst = strconv.AppendInt(dst, c.IssuedAt, 10)
	first := false
	dst = appendInt64Field(dst, &first, "auth_time", c.AuthTime)
	if dst, ok = appendSimpleStringField(dst, &first, "nonce", c.Nonce); !ok {
		return nil, false
	}
	if dst, ok = appendSimpleStringField(dst, &first, "acr", c.ACR); !ok {
		return nil, false
	}
	if dst, ok = appendStringSliceField(dst, &first, "amr", c.AMR, true); !ok {
		return nil, false
	}
	if dst, ok = appendSimpleStringField(dst, &first, "sid", c.SessionID); !ok {
		return nil, false
	}
	if dst, ok = appendSimpleStringField(dst, &first, "azp", c.AuthorizedParty); !ok {
		return nil, false
	}
	if dst, ok = appendSimpleStringField(dst, &first, "at_hash", c.AccessTokenHash); !ok {
		return nil, false
	}
	if dst, ok = appendSimpleStringField(dst, &first, "c_hash", c.CodeHash); !ok {
		return nil, false
	}
	if dst, ok = appendSimpleStringField(dst, &first, "urn:openid:params:jwt:claim:auth_req_id", c.BackchannelAuthReqID); !ok {
		return nil, false
	}
	if dst, ok = appendSimpleStringField(dst, &first, "urn:openid:params:jwt:claim:rt_hash", c.RefreshTokenHash); !ok {
		return nil, false
	}
	if dst, ok = appendIdentityClaimsFields(dst, &first, c.IdentityClaims); !ok {
		return nil, false
	}
	if dst, ok = appendStringSliceField(dst, &first, "groups", c.Groups, true); !ok {
		return nil, false
	}
	dst = append(dst, '}')
	return dst, true
}
