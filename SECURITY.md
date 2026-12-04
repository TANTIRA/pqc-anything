# Security Policy

PQC Anything reads source code, configuration and certificates that it does
not trust, and it gives a verdict that people rely on. A flaw in either part
is a security problem.

## Supported versions

Only the latest release gets security fixes. No version is released yet.
Until the first release, fixes go to the latest commit on the `main` branch.

## Report a vulnerability

Report it in private. Do not open a public issue.

Use GitHub private vulnerability reporting: open the **Security** tab of this
repository and select **Report a vulnerability**.

Include:

- what the problem is, and what an attacker gains;
- the smallest input or steps that show it;
- the commit you tested.

## What you get back

The maintainers answer in 7 days. We tell you when a fix is ready. We credit
you unless you ask us not to.

The tool prints `error: internal error: ...; this is a bug, report it as
SECURITY.md says` and exits with code 3 when it hits a bug it did not expect.
Send that line with your report.

## What is a vulnerability here

- An input that makes the tool run code, read a file outside the scanned
  root, or write into the scanned tree. The one write the tool may make is
  the edit that `fix --write` has judged. The one code the tool may run is a
  witness that `.pqc-anything/config.yaml` names. Normally that is the base
  commit's witness. Even then, the witness runs in a copy of the change, so
  the server, client, build or check that it starts is the change's own code,
  running in the gate's CI job. When a change edits a witness definition or
  a protected path, the witnesses run only after a listed approver has
  approved the last commit of the change, and then they are the change's
  own. No witness runs
  on the commit that first adds the control files. Any other way to make the
  tool run code is a vulnerability.
- Key material or other secret text in the tool's output.
- A change that adds legacy cryptography, or lowers a recorded posture, and
  still gets an **allow** verdict where the design says it must not. This
  covers the `gate` command and the `gate` MCP tool. The
  [review brief](docs/review/cheat-the-gate.md) links the cheats we know of.
- A file that makes the tool crash or hang, so that a check cannot finish.

## What is not

- A legacy algorithm that `scan` did not find in a language or a file type
  that the tool lists as not assessed. Open a normal issue.
- A weakness in a library or a system that the tool scans. Report it to that
  project.
- A verdict from a run where the change under review can edit the CI job.
  The [README](README.md) states that such a verdict is advice only.
