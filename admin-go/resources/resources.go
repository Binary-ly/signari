// Package resources holds the console's views and assets, compiled into the binary, so a
// console is one file with nothing to copy beside it.
package resources

import (
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"html/template"
	"io/fs"
	"net/http"
	"strings"

	"go.laravel.com/web"
)

//go:embed views assets
var files embed.FS

// Views are resources/views, named by path without the extension: views/users/index.html
// is users.index.
var Views, _ = fs.Sub(files, "views")

// Assets are resources/assets: the stylesheet, its fonts and the wordmark.
var Assets, _ = fs.Sub(files, "assets")

// versions maps each asset to a hash of its bytes, so its address changes with it and a
// deploy never pairs new pages with a stylesheet a browser kept from the last one.
var versions = func() map[string]string {
	v := map[string]string{}
	_ = fs.WalkDir(Assets, ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := fs.ReadFile(Assets, name)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(data)
		v[name] = hex.EncodeToString(sum[:6])
		return nil
	})
	return v
}()

// URL is the address of the asset name, versioned by its content. A name that is not an
// asset is an error, so a view that links to a missing file fails its render.
func URL(name string) (string, error) {
	v, ok := versions[name]
	if !ok {
		return "", fs.ErrNotExist
	}
	return "/assets/" + name + "?v=" + v, nil
}

// Funcs are the views' functions: asset is an asset's versioned address.
func Funcs(ctx context.Context) template.FuncMap {
	return template.FuncMap{"asset": URL}
}

var server = http.StripPrefix("/assets/", http.FileServerFS(Assets))

// Serve answers /assets/{path...}. A request carrying the asset's current version may be
// kept for a year; any other is checked again each time.
func Serve(r *web.Request) *web.Response {
	name := strings.TrimPrefix(r.URL.Path, "/assets/")
	cache := "no-cache"
	if v, ok := versions[name]; ok && r.URL.Query().Get("v") == v {
		cache = "public, max-age=31536000, immutable"
	}
	return web.WrapHandler(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Cache-Control", cache)
		server.ServeHTTP(w, req)
	}))(r)
}
