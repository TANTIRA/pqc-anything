# Security Policy

PQC Anything reads source code, configuration and certificates that it does
not trust, and it gives a verdict that people rely on. A flaw in either part
is a security problem.

## Supported versions

No version is released yet. Until the first release, fixes go to the latest
commit on the development branch only.

## Report a vulnerability

Report it in private. Do not open a public issue.

Use GitHub private vulnerability reporting: open the **Security** tab of this
repository and select **Report a vulnerability**.

Include:

- what the problem is, and what an attacker gains;
- the smallest input or steps that show it;
- the commit you tested.

We aim to answer in 7 days. We will tell you when a fix is ready, and we will
credit you unless you ask us not to.

## What is a vulnerability here

- An input that makes the tool run code, read a file outside the scanned
  root, or write into the scanned tree.
- Key material or other secret text in the tool's output.
- A change that adds legacy cryptography, or lowers a recorded posture, and
  still gets an **allow** verdict where the design says it must not. This
  applies once the `gate` command is built.
- A file that makes the tool crash or hang, so that a check cannot finish.

## What is not

- A legacy algorithm that `scan` did not find in a language or a file type
  that the tool lists as not assessed. Open a normal issue.
- A weakness in a library or a system that the tool scans. Report it to that
  project.
- A verdict from a run where the change under review can edit the CI job.
  The [README](README.md) states that such a verdict is advice only.
