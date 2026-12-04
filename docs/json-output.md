# JSON output

Some commands print JSON with `--json`, and the MCP server returns JSON in
each tool result. This page lists each of these documents and its schema.

## The schema version

Every document starts with the key `schema_version`. Its value is a number,
now `1`. All documents share this one number.

- The number goes up when a document loses a key, renames a key, or changes
  the type of a key.
- A new key does not change the number. A program that reads the output
  should ignore keys it does not know.

Each schema sets `additionalProperties: false` on every object the tool
owns. The tests of this repository fail when the tool prints a key that its
schema does not list, so a new key always comes with a schema change.

## The documents

| Command | Schema |
|---|---|
| `scan --json` | [scan.schema.json](schema/scan.schema.json) |
| `scan --check-targets --json` | [scan-targets.schema.json](schema/scan-targets.schema.json) |
| `scan --list-rules --json` | [rules.schema.json](schema/rules.schema.json) |
| `probe --json` | [probe.schema.json](schema/probe.schema.json) |
| `pcap --json` | [pcap.schema.json](schema/pcap.schema.json) |
| `gate --json` | [gate.schema.json](schema/gate.schema.json) |
| `check ID --json` | [check.schema.json](schema/check.schema.json) |
| `plan ID --json` | [plan.schema.json](schema/plan.schema.json) |
| `mcp`: the `structuredContent` of each tool result | [mcp.schema.json](schema/mcp.schema.json) |

The schemas use JSON Schema draft 2020-12. A schema refers to another one by
its file name, so keep the files together in one directory.

`scan --list-rules --json` prints an object, `{"schema_version": 1,
"rules": [...]}`. Before the schema version, it printed a bare array.

The CLI command `fix` prints a patch and text, not JSON. The MCP tool `fix`
returns its report as JSON; `mcp.schema.json` describes it.

## MCP tool results

The `structuredContent` of every tool result starts with `schema_version`,
then `untrusted` and `note`. The `scan`, `plan`, `check` and `gate` tools
put the document of the same CLI command, with its own `schema_version`,
under a key of the tool's name. The `probe` tool returns the rows of
`probe --json` under `endpoints`. The `fix` tool returns its report under
`fix`, or a refusal under `refused`. A refusal of `fix` is an error result
that has `structuredContent`. Other error results have only a text message.

## Values that differ between commands

`gate --json` names the state of each pair of findings with the names of
the matching step: `same`, `new`, `gone`, `moved`, `changed`, `raised`,
`lowered` and `other`. `check --json` prints the words of its text output
instead, such as `unchanged` and `pqc-added`. Each schema lists the values
of its own command.

## CBOM and SARIF

The CycloneDX CBOM (`--cbom`) and the SARIF log (`--sarif`) follow their own
standards, CycloneDX 1.7 and SARIF 2.1.0. They carry the version of their
standard and no `schema_version` key.
