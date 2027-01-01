# Audit export

## Introduction

If you need a copy of the [audit trail](glossary.md#audit-trail) for a
review, run `signari export audit`. It writes a comma-separated values
(CSV) file and leaves the entries in the database.

Use `signari audit archive` only to **move** the oldest entries out of
the database. The archive includes extra columns so you can check it
later without a database connection.

Run the command you need on a machine that can reach the Signari database.

> [!NOTE]
> To send events to a monitoring system as they occur, see [Streaming the audit
> trail](audit-streaming.md).

## Export the trail

Choose a private directory and a new file name. An export replaces the
contents of an existing file. The first command writes `audit.csv`.

For the second command, replace `<uuid>` with your organisation's ID.
It prints January's rows to standard output. Dates start at midnight UTC.
The range includes 1 January and excludes 1 February.

Export the whole trail to a file, or one organisation's entries for a range of
dates:

```sh
signari export audit -out audit.csv
signari export audit -org '<uuid>' -from 2026-01-01 -until 2026-02-01
```

## Read the verification summary

Signari checks the [audit chain](audit-chain-fork.md) in the database
before writing the CSV. Both steps see the same snapshot of the data.
An entry added during the export waits for the next export.

The row count tells you how many entries matched your filters. The
verification count covers the chain Signari checked, including entries
outside your filters. For example, two rows may match a date range even
when Signari checked six entries.

Each row includes its `entry_hash`. You can compare those values with
the database later. Only an [archive](#archiving-the-oldest-entries)
contains the extra columns that `audit verify -file` needs. The command
rejects an ordinary export, even one with every row.

At the end of an export, the summary looks like this:

```
  348 rows
  first entry hash : de712256df9e28bf0015e80ab0b208cf…
  last entry hash  : 974b5f06389b672ab64bba7275ae864d…

  Chain verified over all 348 entries.
```

Signari sends the summary to standard error so it stays out of the CSV.
Check the exit status as well as the file. If the chain is broken, the
command can still write the rows, print a warning and exit with an error.
Keep that output for investigation. Do not present it as a verified trail.

If the summary mentions a [checkpoint](audit-chain-fork.md#living-with-a-chain-that-is-already-broken),
the verification covers only the entries from that checkpoint onwards.

## Reading the IDs

An entry identifies the account by `subject_id`. Look up that ID separately
if you need to know whose account it was.

An entry keeps the `org_id` and `admin_token_id` it had when Signari
recorded the event. The organisation or token may have since been deleted.
Changing those IDs in old entries would break the chain.

## Archiving the oldest entries

> [!WARNING]
> Archiving removes entries from **all organisations** in the database.
> The file becomes the only copy of those entries.
> Protect it and back it up. Use `export audit` for a copy that leaves
> the database unchanged.

Choose a new file name and replace `ops on-call` with the name of the
person or team making the archive. The first command stops at the first
entry dated 1 January 2026 or later, in UTC. The second checks the file
and needs no database connection.

To move the oldest part out of the database without losing the chain:

```sh
signari audit archive -until 2026-01-01 -out audit-to-2026-01-01.csv -by "ops on-call"
signari audit verify -file audit-to-2026-01-01.csv
```

Look for `archive verified` and compare the file's SHA-256 checksum with
the value recorded when you made it. Keep that original value separately.
A matching checksum tells you that you have the same file. Checking the
links between entries alone cannot tell you whether the file ends early.

The archive includes each entry's link to its predecessor and the hash
version. Signari stops at the first entry on or after the cutoff, even
if someone recorded an older event later. It refuses to archive a broken
chain or one that verifies only from a checkpoint.

Signari creates a file that only its owner can read. It refuses to
overwrite an existing file. It writes the archive to disk before removing
any entries. It then records an `audit.archived` event and removes the
archived entries in one transaction.

The event records the number of entries, the last archived hash and the
file's SHA-256 checksum. Verification in the database continues from the
last archived hash. If a later archive includes that event, verifying the
later file also prints the earlier file's checksum.
