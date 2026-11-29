# Audit export

## Introduction

A compliance reviewer, or anyone looking into an incident, often needs Signari's
audit trail as a file. The hard part is showing that the file is the whole trail,
and that nobody edited it.

`signari export audit` writes the trail as comma-separated values (CSV), with the
hash chain that proves it is complete. `signari audit archive` moves the oldest
entries out of the database into such a file, without breaking the chain.

Both are commands you run from the command line.

## Export the trail

Export the whole trail to a file, or one organisation's entries for a range of
dates:

```sh
signari export audit -out audit.csv
signari export audit -org <uuid> -from 2026-01-01 -until 2026-02-01
```

## Any system can produce a CSV

The question a compliance reviewer cannot normally answer is whether the export is
**complete and unedited**. A CSV is a text file. One row removed between the
database and the reviewer looks exactly like a row that never existed.

This trail is hash-chained: each entry commits to its predecessor. So the export
carries the chain with it:

- The chain is **verified before any rows are written**.
- The verification and the rows are read from **one snapshot**, so a row written
  while the export runs is in neither.
- `entry_hash` is a column, not a footnote.
- The summary states the first and last hash of the range.

Together, those let a reviewer confirm that the file they hold is the trail the
database has. A later dispute can then be settled by recomputation, instead of
trust.

At the end of an export, the summary looks like this:

```
  348 rows
  first entry hash : de712256df9e28bf0015e80ab0b208cf…
  last entry hash  : 974b5f06389b672ab64bba7275ae864d…

  Chain verified over all 348 entries.
```

The summary goes to **stderr**. So redirecting stdout to a file still shows the
administrator what they produced. It also means an integrity statement can never be
mistaken for a row of data.

A failed verification is stated loudly, and exits non-zero. An export that quietly
omitted it would carry the appearance of integrity without the fact. That is worse
than no export at all.

## Pseudonymous by construction

The trail stores `subject_id`, never an email address, and never an IP address
treated as identity. So an export says what happened to which account. Resolving an
account to a person is a separate, deliberate step somebody has to take.

## Entries outlive what they name

An audit entry is not current state. It records what was true when it was
written. So an entry keeps its `org_id` and `admin_token_id` after the
organisation or the admin token they name is deleted. An entry naming an
organisation or token that no longer exists is not dangling: that is the point.
Referential integrity is a rule for current state.

Both columns are inside the chain hash. A database rule that cleared them on a
deletion would rewrite history, and every rewritten entry would then fail
verification. Revoking admin tokens is routine, so the chain would report
tampering after ordinary administration.

`TestRevokingATokenDoesNotRewriteHistory` asserts that no foreign key on
`core.audit_events` can change a written entry, because adding one back looks
like tidying.

A hash chain cannot be re-sealed, since rehashing the affected entries would
defeat the mechanism. If a chain is ever broken, the honest record is a
[checkpoint](audit-chain-fork.md#living-with-a-chain-that-is-already-broken)
that says why, in the trail itself.

## Archiving the oldest entries

The trail grows for as long as the deployment runs. To move the oldest part out of
the database without losing the chain:

```sh
signari audit archive -until 2026-01-01 -out audit-to-2026-01-01.csv -by "ops on-call"
signari audit verify -file audit-to-2026-01-01.csv     # anywhere, no database
```

The command verifies the whole chain first, and refuses if it does not verify.
Removing part of a broken chain would remove the evidence of the break.

A chain that verifies only from a [checkpoint](audit-chain-fork.md#living-with-a-chain-that-is-already-broken) cannot be
archived either. The part before the checkpoint is disclaimed, and a file cannot
make it verify.

It archives a prefix of the chain: every entry before the first one dated on or
after `-until`. The file carries every column the hash covers, including each
entry's link to the one before and its hash version. So `audit verify -file` checks
it with nothing but the file.

The file is created new, and never written over an existing one. It is readable by
its owner alone, and synced to disk before anything is removed.

Then, in one transaction, the command records an `audit.archived` entry in the chain
and removes the archived entries. The entry names the last archived hash, how many
entries were archived, and the file's SHA-256.

From then on, verification starts from that hash, so the first entry left must still
link to the last one archived. Removing one more entry breaks the chain exactly as
before. The command refuses if the chain no longer starts where the file ends. It
also refuses if the entries it would remove are not exactly the ones it wrote.

Each archive record is archived in turn by the next archive, inside its file. So a
sequence of archive files chains: each one starts from the last hash of the file
before. `audit verify -file` prints the earlier file's SHA-256 when the file holds
its record.

> [!WARNING]
> Once archived, a file is the only copy of those entries. Keep it as you keep
> backups.
