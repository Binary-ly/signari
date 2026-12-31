package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"signari.dev/engine/internal/config"
	"signari.dev/engine/internal/keys"
	"signari.dev/engine/internal/store"
)

// localSecret reads a secret the configuration file at configPath names by
// reference: from this process's environment, or from a file, a
// relative one beside the configuration. Only the command line reads one; the
// Admin API refuses a file that names any, since there it would read the
// server's.
func localSecret(configPath string) func(config.SecretRef) (string, error) {
	dir := filepath.Dir(configPath)
	return func(ref config.SecretRef) (string, error) {
		if ref.Env != "" {
			v, ok := os.LookupEnv(ref.Env)
			if !ok {
				return "", fmt.Errorf("%s is not set", ref.Env)
			}
			return v, nil
		}
		path := ref.File
		if !filepath.IsAbs(path) {
			path = filepath.Join(dir, path)
		}
		f, _, err := openSecretFile(path)
		if err != nil {
			return "", err
		}
		defer f.Close()
		raw, err := io.ReadAll(f)
		if err != nil {
			return "", err
		}
		// One trailing newline is how a file of one line ends, not part of it.
		return strings.TrimSuffix(strings.TrimSuffix(string(raw), "\n"), "\r"), nil
	}
}

// Check the file type before opening a possible pipe, then check the identity
// and engine settings on the descriptor that the caller will actually read.
func openSecretFile(path string) (*os.File, os.FileInfo, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("%s must name a regular file", path)
	}
	f, err := os.Open(path) // #nosec G304 -- local CLI input, never an API path
	if err != nil {
		return nil, nil, err
	}
	opened, err := f.Stat()
	if err == nil && (!opened.Mode().IsRegular() || !os.SameFile(info, opened)) {
		err = fmt.Errorf("%s changed while opening the secret file", path)
	}
	if err == nil {
		err = checkSecretFile(opened, path)
	}
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	return f, opened, nil
}

func checkSecretFile(info os.FileInfo, path string) error {
	// Never a file the engine reads its own settings from, the root key's
	// above all, whatever it is called here: the reference beside a URL
	// would send it there.
	for _, kv := range os.Environ() {
		name, value, _ := strings.Cut(kv, "=")
		if !strings.HasPrefix(name, "SIGNARI_") || !strings.HasSuffix(name, "_FILE") || value == "" {
			continue
		}
		if setting, err := os.Stat(value); err == nil && os.SameFile(info, setting) {
			return fmt.Errorf("%s is the file %s names, a setting of the engine and never another "+
				"system's secret", path, name)
		}
	}
	return nil
}

// readPrivateLine preserves spaces and removes only the final line ending.
// Check the opened file before reading it. An empty value must never
// become an anonymous bind or a generated replacement secret.
func readPrivateLine(path, flagName string) (string, error) {
	f, opened, err := openSecretFile(path)
	if err != nil {
		return "", fmt.Errorf("%s: %w", flagName, err)
	}
	defer f.Close()
	perm := opened.Mode().Perm()
	if perm != 0o400 && perm != 0o600 {
		return "", fmt.Errorf("%s must be a private file with mode 0400 or 0600", flagName)
	}
	const limit = 64 << 10
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return "", fmt.Errorf("%s: %w", flagName, err)
	}
	password := strings.TrimSuffix(strings.TrimSuffix(string(raw), "\n"), "\r")
	if len(raw) > limit || password == "" || strings.ContainsAny(password, "\r\n") {
		return "", fmt.Errorf("%s must contain one nonempty line in at most 64 KiB", flagName)
	}
	return password, nil
}

// racCredentials reads what a connection signs in with from files. A file and
// never a flag, because a flag is on the command line, and that can be read by
// anybody on the machine for as long as the command runs. An empty file is refused:
// it would register a connection that asks for the password somebody meant it to
// hold.
func racCredentials(login, passwordFile, keyFile, passphraseFile string) (store.RACCredentials, error) {
	read := localSecret(".")
	c := store.RACCredentials{Login: login}
	for _, f := range []struct {
		path string
		into *string
	}{{passwordFile, &c.Password}, {keyFile, &c.PrivateKey}, {passphraseFile, &c.Passphrase}} {
		if f.path == "" {
			continue
		}
		value, err := read(config.SecretRef{File: f.path})
		if err != nil {
			return c, err
		}
		if value == "" {
			return c, fmt.Errorf("%s is empty", f.path)
		}
		*f.into = value
	}
	return c, nil
}

// rootKeyIfGiven is the root key when this process is given one, and nil
// otherwise: a file that declares nothing holding a secret is planned and
// applied without it, and the plan refuses one that needs it, saying why.
func rootKeyIfGiven() (*keys.RootKey, error) {
	if os.Getenv("SIGNARI_ROOT_KEY") == "" && os.Getenv("SIGNARI_ROOT_KEY_FILE") == "" {
		return nil, nil
	}
	return rootKey()
}
