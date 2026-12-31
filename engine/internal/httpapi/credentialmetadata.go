package httpapi

import (
	"encoding/json"
	"math"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Only an explicit application/jwt opts a wallet into signed metadata.
// A wildcard alone must keep working for ordinary JSON discovery clients.
func wantsSignedMetadata(lines []string) bool {
	jwtQ, jsonQ, appQ, anyQ := -1.0, -1.0, -1.0, -1.0
	for _, line := range lines {
		for _, part := range strings.Split(line, ",") {
			media, p, err := mime.ParseMediaType(part)
			if err != nil {
				continue
			}
			q := 1.0
			if value, ok := p["q"]; ok {
				q, err = strconv.ParseFloat(value, 64)
				if err != nil || math.IsNaN(q) || q < 0 || q > 1 {
					continue
				}
				delete(p, "q")
			}
			if len(p) != 0 {
				continue
			}
			switch media {
			case "application/jwt":
				jwtQ = max(jwtQ, q)
			case "application/json":
				jsonQ = max(jsonQ, q)
			case "application/*":
				appQ = max(appQ, q)
			case "*/*":
				anyQ = max(anyQ, q)
			}
		}
	}
	if jsonQ < 0 {
		jsonQ = appQ
	}
	if jsonQ < 0 {
		jsonQ = anyQ
	}
	return jwtQ > 0 && jwtQ >= jsonQ
}

// OpenID4VCI 1.0 §12.2.3 puts every metadata parameter at the top level.
// The issuer's checked chain authenticates this document even before a wallet
// has learned where to fetch the issuer's other keys.
func (s *Server) writeSignedCredentialMetadata(w http.ResponseWriter, r *http.Request, doc map[string]any) {
	now := time.Now()
	doc["iss"] = s.credentialIssuerID()
	doc["sub"] = s.credentialIssuerID()
	doc["iat"] = now.Unix()
	doc["exp"] = now.Add(5 * time.Minute).Unix()
	raw, err := json.Marshal(doc)
	var jwt string
	if err == nil {
		var sign func([]byte, string) (string, error)
		sign, err = s.credentialSigner(true, now)
		if err == nil {
			jwt, err = sign(raw, "openidvci-issuer-metadata+jwt")
		}
	}
	if err != nil {
		s.log.ErrorContext(r.Context(), "signing credential issuer metadata", "err", err)
		w.Header().Set("Cache-Control", "no-store")
		writeError(w, http.StatusInternalServerError, "server_error", "credential issuer metadata unavailable")
		return
	}
	w.Header().Set("Content-Type", "application/jwt")
	w.Header().Set("Cache-Control", "public, max-age=240, must-revalidate")
	_, _ = w.Write([]byte(jwt))
}
