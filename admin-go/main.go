// Command console is Signari's administration console on Laravel Go: the move from the
// PHP console in admin/, in progress (admin-go/README.md).
package main

import (
	laravel "go.laravel.com"

	"signari.dev/console/bootstrap"
)

func main() {
	laravel.Run(bootstrap.Options())
}
