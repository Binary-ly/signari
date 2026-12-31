# Prompts during sign-in

## Introduction

Sometimes a person must do something on the way in. They may need to accept new
terms, fill in a field the directory did not supply, or see a notice. A "prompt" is a page that
asks for it during sign-in.

The built-in sign-in flow shows a prompt after the person has proved who they are, and before it
gives them a session. Every answer is kept, with the version of the prompt it
answered. The steps that come before a prompt are set by a
[sign-in flow](flows.md).

You write a prompt as a YAML file, and install it with `signari prompt set`.

> [!NOTE]
> A prompt collects a reply, such as agreement to terms. For an extra identity check
> during sign-in, see [external factors](external-factors.md).

## Define a prompt

This prompt asks the person to accept new terms of service, and to say which
team they are in:

```yaml
# terms.yaml
slug: terms
title: Terms of service
body: We have updated our terms. Please read and accept them to continue.
once: true
fields:
  - type: notice
    label: "By continuing you agree to the acceptable use policy dated 2026-08-01."
  - name: accept
    type: checkbox
    label: I accept the terms of service
    required: true
  - name: department
    type: select
    label: Which team are you in?
    options: [engineering, finance, support]
    required: true
```

Install it in an organisation, then list the organisation's prompts:

```sh
signari prompt set -org '<uuid>' -prompt-file terms.yaml
signari prompt list -org '<uuid>'
```

A prompt is a block of YAML. A change to it shows up in a pull request, and it
cannot be edited by accident in a console.

## A prompt comes before the session

The prompt is shown between authentication and the session. A person who answers
it is signed in, and a person who does not is not.

This is the state after a correct password, while the prompt waits for an
answer:

```
correct password → Terms of service
                   session cookies: 0
                   GET /account → 303
```

Establishing the session first and prompting afterwards would make the prompt
advisory, because a signed-in person can navigate elsewhere.

## Check a custom sign-in flow

The built-in flow checks for pending prompts on every sign-in route. If you
use a [custom flow](flows.md), a route without a `prompt` stage can create
a session without asking the person to accept the terms.

To require a reply, put `- {stage: prompt, when: prompts_pending}` after
the identity checks and before `- session`. In your flow tests, include a
case with `prompts_pending: true` and expect `prompt` before `session`.
Run [`signari doctor`](doctor.md) after applying the flow. It warns if it
finds a route that can skip an enabled prompt.

An answer is written, and what is still outstanding is checked again, in one
database **transaction**. The check reads through that transaction, not through
the connection **pool**, the shared set of database connections. The pool cannot
see the answer until the transaction commits, so a check through it would find
the prompt still waiting.
`TestPendingPromptsSeesAnUncommittedAnswer` answers a prompt inside a
transaction, and checks that the same transaction finds nothing outstanding.

## An unticked box is not agreement

Browsers do not send unchecked checkboxes. A validator that asks "is the field
present and non-empty" cannot tell *"I did not agree"* from *"this field was not
in the form"*. A fix that accepts a missing field would also accept an unticked
box.

A required box left unticked is refused with this error:

```
please complete: I accept the terms of service
```

`""`, `"0"`, `"false"` and absence are all refused for a required checkbox. An
unticked *optional* box is recorded as `false`, not omitted, because "they
declined" and "they were never asked" are different facts.

A select value that was not offered is refused too, because that submission did
not come from the rendered form.

## Answers are kept

An answer is not reduced to a yes or a no. The stored answer keeps every field,
like this answer to the terms prompt:

```json
{"accept": "true", "department": "engineering"}
```

Each answer is its own row. It records when it was given, and the **version** of
the prompt it answered. It also keeps a hash of the title, body and fields
exactly as they stood. So the record shows what each person agreed to, and when.

A response is never changed in place: the database refuses an update to one. The
answer is also written to the audit trail with its version, for whoever has the
export and not the database.

## Editing a prompt asks again

The version moves when the title, the body or the fields change, and only then.
Reordering a prompt, or switching it on or off, leaves the version as it is.

A `once` prompt is outstanding until its **current** version is answered. So new
terms are put to everybody at their next sign-in, and their answers to the old
ones are kept. Setting a changed prompt says how many people will be asked
again:

```
signari prompt set -org <uuid> -prompt-file terms.yaml
prompt terms, version 2
  412 person(s) who answered an earlier version will be asked again; their
  earlier answers are kept
```

The version is decided by the database, on every write, so no writer can change
the terms without moving it. The page carries the version it showed. Terms
edited while somebody was reading them are shown again, not accepted on their
behalf. `prompt list` counts the people who have answered the current version.

## An answer can be an attribute

To save the person's team on their profile, first declare `department` as
a string [attribute](admin-api.md#attributes-of-people). In `terms.yaml`,
keep the notice and the acceptance checkbox. Replace only the last field,
starting at `- name: department`, with this entry under `fields`:

```yaml
  - name: team
    type: select
    label: Which team are you in?
    options: [engineering, finance, support]
    required: true
    attribute: department
```

Run `signari prompt set` again. The fields changed, so the next sign-in
asks for the new version. Signari saves the answer and the attribute
together. A [claim mapper](admin-api.md#claim-mappers) can then include
the department in the next token.

`prompt set` refuses the field unless the organisation has declared the
attribute. It also refuses the field unless every answer it can give fits the
attribute's type. A checkbox into a boolean is fine, but a select offering `yes`
and `no` into a boolean is not. That is refused when the prompt is defined, not
at somebody's sign-in.

A personal attribute is sealed under the person's key, as any other write is. A
field left blank leaves the attribute as it was. A notice collects nothing, so
it cannot name an attribute. Neither can two fields name the same one.

The prompt writes whether or not the attribute is `user_writable`. That setting
governs the person's own profile page. Mapping a field is the administrator
deciding to collect the value. Each write is recorded as
`user.attributes_updated` with `by: prompt`, naming the attributes and never
their values.

## Required attributes nobody has given

Sign-up refuses an account without a `required` attribute the person may write.
But some accounts were made before the attribute was required, and never met
that check. They were made by an administrator, by an import or by a directory.
The `prompt` stage asks for those attributes too, after the administrator's
own prompts.

It is a page of its own, in the reader's language. It has one field for each
required, `user_writable` attribute the person holds no value for. A yes-or-no
attribute is a box, and unticked means no. A blank field is refused, naming it.

The answer is written as the person's profile writes it, so nothing they could
not set there can be set here. It is recorded as `user.attributes_updated` with
`by: sign-in`. Once given, it is not asked again.

A required attribute the person may not write is an administrator's to fill, and
is never asked. The page's slug, `signari.required-attributes`, is reserved: no
prompt of the administrator's may take it.

## `once`

`once: true` asks until the person answers the current version.
`once: false` asks each time the sign-in flow reaches the prompt stage.

Set `once` explicitly. If you leave it out, `signari prompt set` and the
Admin API's prompt endpoint use `true`. The `prompts` section of an
organisation's [configuration file](config-as-code.md) uses `false`.

A prompt containing only notices is refused when it is defined. It collects
nothing, so it can never be answered, and it would be shown on every sign-in.
