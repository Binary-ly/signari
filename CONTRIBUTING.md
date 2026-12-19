# Contributing to Signari

Thank you for wanting to help. This page says how a change gets in: what to open,
what a pull request needs, and the one agreement a first contribution asks for.

## Reporting

- **A bug or an idea:** open an issue at
  <https://github.com/Binary-ly/signari/issues>. Say what you did, what you expected
  and what happened instead, with the version or commit and the relevant log lines.
- **A vulnerability:** never in a public issue. Follow [SECURITY.md](SECURITY.md),
  which reports it privately.

## Before you start

For anything larger than a small fix, open an issue first and say what you intend to
change. An identity provider has decisions that cannot be reversed lightly (the
database schema, the key layer, the session model), and agreeing on the approach
before the code saves both of us a rewrite. Those decisions are recorded in the
repository's `adr/` folder, and a documentation change follows the
writing guide in [the contributing folder](https://github.com/Binary-ly/signari/tree/main/contributing).

## A pull request

Open it against `main`, one focused change per pull request. It is ready when:

- **It builds and is formatted.** From `engine/`:

  ```sh
  go build ./... && go vet ./... && test -z "$(gofmt -l .)"
  go run honnef.co/go/tools/cmd/staticcheck@v0.8.2 ./...
  ```

  From `admin/`, for the console:

  ```sh
  vendor/bin/pint --test && vendor/bin/phpstan analyse --memory-limit=1G
  ```

- **It comes with tests of what it adds or fixes**, and the suite passes. The engine's
  tests need a PostgreSQL database and fail without one, rather than skipping the
  database tests:

  ```sh
  createdb signari_test
  SIGNARI_DSN=postgres:///signari_test go run ./cmd/signari migrate bootstrap   # migration 0001, as a superuser
  psql -d signari_test -c '\password signari_engine'                           # 0001 made the role with no password
  SIGNARI_DSN='postgres://signari_engine:<that password>@localhost/signari_test' go run ./cmd/signari migrate up
  SIGNARI_TEST_DSN=postgres:///signari_test go test -count=1 ./...
  ```

  These run as you, over PostgreSQL's local socket, and assume you are a PostgreSQL
  superuser, as Homebrew's PostgreSQL sets up. On Debian or Ubuntu, make yourself one
  first with `sudo -u postgres createuser --superuser "$USER"`.

  The console's suite runs from `admin/` with `composer test`, also against PostgreSQL.
  A fix comes with a test that fails without it.

  CI also checks that the security packages' tests notice small changes to their
  code. `tools/mutate` turns one operator at a time, such as `==` into `!=` or `&&`
  into `||`, and runs the package's tests against each change. It fails when a
  package's tests catch fewer of these changes, or run less of the package, than
  [tools/mutate/baseline.json](tools/mutate/baseline.json) records. It lists each change
  the tests missed, with its file and line. You can run it yourself from
  `tools/mutate`:

  ```sh
  go run . -module ../../engine -baseline baseline.json
  ```

- **The documentation moves with the code.** A new or changed command, setting or Admin
  API route belongs on [docs/cli.md](docs/cli.md),
  [docs/configuration.md](docs/configuration.md) or
  [docs/admin-api.md](docs/admin-api.md) in the same change; tests in
  `engine/internal/docsync` fail the build when code and these pages disagree.

- **It adds no new static-analysis finding.** CI runs govulncheck, gosec against
  [engine/gosec-baseline.txt](engine/gosec-baseline.txt) and CodeQL. A finding that is
  not a defect is explained where it is, as
  [docs/security-scanning.md](docs/security-scanning.md) does for the ones there now.

- **Its commit messages say what changed and why it matters**, in a sentence.

CI runs all of this on every pull request, and the maintainer reviews it before it is
merged.

## Code style

Each language follows a published style guide, and CI enforces the parts a tool can
check:

- **Go** follows [Effective Go](https://go.dev/doc/effective_go) and the [Go Code
  Review Comments](https://go.dev/wiki/CodeReviewComments). `gofmt`, `go vet` and
  `staticcheck` must pass.
- **PHP**, in the console, follows Laravel's coding style, as [Laravel
  Pint](https://laravel.com/docs/pint)'s default `laravel` preset applies it.
  Larastan must pass at the level set in `admin/phpstan.neon`.
- **Documentation** follows the writing guide in [the contributing folder](https://github.com/Binary-ly/signari/tree/main/contributing),
  and `TestTheDocsFollowTheHouseStyle` checks its mechanical rules.

An exception to a tool's rule is rare, and is explained in a comment where it
occurs, so that a reviewer can judge it and a tool can find it later.

## How a pull request is reviewed

The maintainer, or a reviewer named in [governance](GOVERNANCE.md), reads every pull
request from a contributor before it is merged, and checks:

1. **That it is worth having.** It fixes a real problem or adds something the
   [roadmap](docs/roadmap.md) wants, and it does one thing.
2. **That it is correct.** The tests cover what changed, including the failure
   cases, and a fix comes with a test that fails without it. CI is green.
3. **That it is safe.** Input from outside is checked against what is allowed.
   Every Admin API route checks the token's scopes and organisation. Nothing secret
   reaches a log, an error message or a URL. An HTTP call to an address that a
   request or another server can choose goes through `safedial`. No query reaches
   another organisation's rows.
4. **That the documentation still tells the truth.** Pages describing the changed
   behaviour change in the same pull request.
5. **That the CLA is signed,** for a first contribution.

A contributor's pull request is merged when the maintainer or a reviewer has
approved it and CI passes. Whoever reviews it says what must change, and why, in the
pull request itself.
Until a reviewer is named, the maintainer's own changes are checked by CI only.

## A first contribution

Issues labelled [`good first issue`](https://github.com/Binary-ly/signari/labels/good%20first%20issue)
are small, self-contained and described well enough to start on. Say in the issue
that you are taking one, so that two people do not.

## The Contributor License Agreement

Signari is released under [AGPL-3.0-only](LICENSE), and its copyright holder also
offers it under other terms, which [NOTICE.md](NOTICE.md) explains. That is only
possible while the copyright stays in one place, so **a first contribution asks you to
sign the [Contributor License Agreement](CLA.md)** before it is merged. The CLA
Assistant bot comments on your first pull request with a link to it, and you sign by
replying with exactly:

    I have read the CLA Document and I hereby sign the CLA

The agreement says what it grants, so read it before you sign. It covers your later pull
requests too.

## Conduct

Be direct about the code and kind to the people. Disagreement about a change belongs
in its pull request or issue, argued from what the change does. The
[code of conduct](CODE_OF_CONDUCT.md) says what is not accepted and how to report it.
