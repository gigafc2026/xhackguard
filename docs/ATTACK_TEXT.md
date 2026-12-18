# Attack and patch text

A finding that only names a location still leaves two questions open: how do I
prove it, and what do I type to fix it. Every finding now carries both, so a
report can be handed to someone who was not in the room when it was produced.

## Where the text lives

`finding.extra["attack"]` and `finding.extra["patch"]`, both strings, both
optional. They ride along in `to_dict()`, so JSON and SARIF carry them without
any change to `Finding`.

Precedence is simple: **a plugin that writes its own text wins**. The engine
only fills what is empty, and only ever fills the empty half of the pair. A
plugin that writes `attack` but not `patch` keeps its wording and gets a patch
anyway.

## Who fills them

`core/engine.py` calls `attack.enrich_all(findings, root=ctx.root)` in
`_run_one()`, after the plugin returns and before any finding is handed to the
UI, the console or an exporter. Because it sits in the engine, a plugin written
next year gets the feature without knowing it exists.

`core/attack.py` resolves the class from `finding.tags` first (the rule key,
e.g. `sqli.php`), then from `finding.cwe`. If neither maps, nothing is written
and the finding is untouched.

## What the resolver does

The plugin stores the offending line in `extra["sink"]`. That line often holds
only a local variable (`where id='$idx'`), so the resolver reads the file and
walks up to 40 lines looking for the assignment that gave the variable its
value (`$idx = $_GET['p']`). It stops at the first assignment that carries a
request source.

- The source decides the payload shape: `$_GET` and `$_POST` give a `curl` with
  a query string or a body, `$_COOKIE` gives `-b`.
- The quoting is read from the variable usage (`'$idx'` is quoted, `-$jumlah`
  is bare), never from the array key, which is always quoted and says nothing
  about the query.
- No source found anywhere means a `PARAM` placeholder plus a note telling the
  reader to trace the caller.

Resolution is one hop. `$a = $_GET['x']; $b = $a;` at the sink resolves to
nothing, and that is deliberate: a wrong parameter name is worse than a
placeholder.

## The table

`data/attack_methods.json`, keyed by class, each with `method`, `steps`,
`payloads`, `verify`, `false_positive` and `patch`.

`payloads` has up to four variants: `quoted`, `bare`, `cookie`, `generic`.
Every payload must contain `{param}`; `tests/test_attack.py` enforces it. The
`patch` block is keyed by language with a `generic` fallback, and uses `{sink}`
for the original line.

Adding a class is three steps: a `classes` entry, a line in `CLASS_BY_KEY` and
one in `CLASS_BY_CWE`. Nothing else needs to change.

## Limits worth stating in the report

- The text is a **starting point**, not proof. `verify` describes how to confirm
  by hand because the scanner never sends a request.
- A banner or a pattern does not know about a WAF, a cast, or a placeholder one
  line away. `false_positive` names the case that most often makes the finding
  harmless.
- The patch shows the shape of the fix, not the whole file. `also` carries the
  part people skip: allow-list identifiers, cast numerics, re-check redirects.

## Tests

- `tests/test_attack.py` - table validity, source detection, quoting, resolution
  against temp files, idempotency, capping.
- `tests/test_attack_export.py` - every exporter renders both blocks, HTML
  escapes payload markup, empty text produces no empty section.
