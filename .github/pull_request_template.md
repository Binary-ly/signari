## What this changes, and why

<!-- One or two sentences. Link the issue if there is one. -->

## How it was checked

<!-- The tests added or changed, and anything run by hand against a running engine. A fix comes with a test that fails without it. -->

## Before it is merged

- [ ] It builds, is formatted and vetted (`go build ./... && go vet ./... && test -z "$(gofmt -l .)"` in `engine/`), and `staticcheck ./...` passes.
- [ ] A console change passes `vendor/bin/pint --test` and `vendor/bin/phpstan analyse --memory-limit=1G` in `admin/`.
- [ ] A new or changed command, setting or Admin API route is on `docs/cli.md`, `docs/configuration.md` or `docs/admin-api.md`.
- [ ] A first contribution has signed the Contributor License Agreement, which the CLA check asks for.
