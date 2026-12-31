package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"signari.dev/engine/internal/oid4vci"
)

// Only local, operator-provided files. Each file contains the public leaf,
// any intermediates in path order and the root to trust for that chain.
func credentialSigningChains(raw string, served []servedInstance) (map[string]*oid4vci.SigningChains, error) {
	if raw == "" {
		return nil, nil
	}
	var files []struct {
		Issuer string `json:"issuer"`
		File   string `json:"file"`
	}
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&files); err != nil {
		return nil, err
	}
	if len(files) == 0 || dec.Decode(new(any)) != io.EOF {
		return nil, errors.New("expected one non-empty JSON array of issuer and file pairs")
	}
	known := make(map[string]bool)
	for _, inst := range served {
		known[inst.issuer] = true
	}
	bundles := make(map[string][][]byte)
	for _, f := range files {
		if !known[f.Issuer] || !filepath.IsAbs(f.File) {
			return nil, errors.New("each chain needs a served issuer and an absolute file path")
		}
		pem, err := readCredentialChain(f.File)
		if err != nil {
			return nil, fmt.Errorf("loading credential certificate for %s: %w", f.Issuer, err)
		}
		bundles[f.Issuer] = append(bundles[f.Issuer], pem)
	}
	out := make(map[string]*oid4vci.SigningChains)
	for issuer, b := range bundles {
		chains, err := oid4vci.NewSigningChains(issuer, b, time.Now())
		if err != nil {
			return nil, fmt.Errorf("%s: %w", issuer, err)
		}
		out[issuer] = chains
	}
	return out, nil
}

func readCredentialChain(path string) ([]byte, error) {
	f, err := os.Open(path) // #nosec G304 G703 -- an operator-selected local certificate file, never a request parameter
	if err != nil {
		return nil, err
	}
	defer f.Close()
	const maxSize = 1 << 20
	b, err := io.ReadAll(io.LimitReader(f, maxSize+1))
	if len(b) > maxSize {
		return nil, errors.New("credential signing chain file exceeds 1 MiB")
	}
	return b, err
}
