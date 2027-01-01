# v1check

`v1check` reports, for every claim Signari 1.0 makes, whether its proof passes. The claims are in
`release/v1.json`. None of them carries a status: each run works the status out from the evidence, so a
claim that stops being true stops passing without anyone editing a file.

```sh
go -C tools/v1check run . -root ../..             # at the checked-out commit, reading GitHub
go -C tools/v1check run . -root ../.. -offline    # nothing fetched; workflow and page proofs are unverified
go -C tools/v1check run . -root ../.. -json       # the same report as JSON
```

A claim passes only when it has evidence, every piece of it passes, and its `needs` list is empty. The
exit status is 0 only when every claim passed, 1 when any did not, and 2 when the claims file or a flag is
wrong. The release workflow runs it before it signs anything: a release from v1.0 on is not signed, and
gets no image, unless the exit status is 0.

## Evidence

| Kind | Fields | Passes when |
|---|---|---|
| `workflow` | `workflow` (a file in `.github/workflows`), `job`, optionally `step` | The workflow file declares the job and step, and in the newest completed run of that workflow at the commit, the job and step concluded `success`. Read from the GitHub API, with `GH_TOKEN` or `GITHUB_TOKEN` if set |
| `page` | `url` (https), `contains` | The page answers 200 and contains the text |
| `document` | `path` (inside the repository), `sha256` | The file's SHA-256 is the one recorded |

Each report reads the latest completed run and its jobs once per workflow at the requested commit.
Every job and step still gets its own result. Run the checker again to pick up a later run.

If a workflow runs only when certain paths change, check that it ran at the release commit.
For example, the Helm check can be started manually. A pass at an earlier commit does not count.

`needs` lists the evidence a claim does not have yet, in words. A claim with anything in it is missing.
Move an item out of `needs` only in the commit that adds the evidence that replaces it.

## Statuses

| Status | Meaning |
|---|---|
| `passed` | Every piece of evidence was checked and holds, and nothing is needed |
| `failed` | A piece of evidence was checked and does not hold |
| `missing` | Something is still needed, or a workflow has no completed run at the commit |
| `unverified` | A proof could not be checked from here (`-offline`). Never a pass |

The test `TestTheClaimsFileHoldsTogether` checks the real claims file offline on every run: a renamed CI
job or step, or a changed document, fails it before it can fail a release.
