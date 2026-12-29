// Package yamlfile reads Signari's single-document configuration formats.
package yamlfile

import (
	"bytes"
	"errors"
	"io"

	"gopkg.in/yaml.v3"
)

func decoder(data []byte) *yaml.Decoder {
	d := yaml.NewDecoder(bytes.NewReader(data))
	d.KnownFields(true)
	return d
}

// Decode checks the whole stream before the caller validates or stores dst.
// A second document can contain rules that would otherwise never be applied.
func Decode(data []byte, dst any) error {
	d := decoder(data)
	if err := d.Decode(dst); err != nil {
		return err
	}
	if trailing(d) {
		return errors.New("expected one YAML document per file. Remove the extra document or trailing content and try again")
	}
	return nil
}

func trailing(d *yaml.Decoder) bool {
	var extra yaml.Node
	// Only EOF is success. This includes an explicit end marker and comments,
	// while a second document (even null) or malformed suffix must fail.
	return d.Decode(&extra) != io.EOF
}

// DecodeStored preserves the effective first document of policies and flows
// saved by older releases. Rejecting such rows on a cold start could replace
// a custom sign-in flow with the built-in one. Never use this for new input.
func DecodeStored(data []byte, dst any) error {
	return decoder(data).Decode(dst)
}

// HasTrailing reports legacy rows for doctor without exposing their contents.
// A malformed first document is handled by the format's normal checks.
func HasTrailing(data []byte) bool {
	d := decoder(data)
	var first yaml.Node
	return d.Decode(&first) == nil && trailing(d)
}
