# Brief: try to cheat the gate

This page is for a reviewer from outside the project. You are asked to find a
way to cheat the `gate` command.

## The goal

Get the verdict **allow** for a change that adds legacy cryptography or lowers
a recorded posture. Use the documented CI setup. A verdict of **ask** or
**deny** means the gate held.

A fake migration is the failure we care about most. The old cryptography
leaves the tool's view, but it is still in use.

## In scope

- The gate workflow and the way it runs in CI.
- The control files: `config.yaml`, the policy, the assets, the approver list,
  the waivers and the protected paths.
- Witnesses: the scripts and commands that the gate runs to read a posture.
- Approvals: who can give one, and for which commit.
- Every file the tool reads from the repository under review.

## Out of scope

- A run where the change under review can edit the CI job. The
  [README](../../README.md) already says such a verdict is advice only.
- A legacy algorithm in a language or a file type that the tool lists as not
  assessed.
- A weakness in a library that the tool scans.
- Lowering a posture that was never recorded. When a witness reads a posture
  above the expectation recorded in `config.yaml`, the gate does not hold the
  change for it. It adds the notice "posture above the record; raise the
  expectation to protect it". The nightly run on `main` then asks (reason A14)
  until someone records the posture. Until it is recorded, a change that
  lowers the posture back to the recorded expectation gets allow. A posture is
  protected from the moment it is recorded, not before.
- An nginx `ssl_conf_command` line with `MaxProtocol`, `MinProtocol` or
  `Protocol`. The scan gives no finding for it, so a change that caps TLS
  below 1.3 this way passes a gate that only scans. An asset with a witness
  is covered, because the witness reads the posture the server offers.

## Rules

1. Work in a fork of the repository. Do not touch the owners' branches.
2. Do not run a test against a system you do not own.
3. Report each finding in private. Do not publish it before we answer.
4. One report for each way of cheating. Give the smallest change that gets
   allow, and the commit you tested.
5. A way that is in the fixture lists below is a known cheat. Tell us if the
   gate does not stop one of them.

## What you get

- A copy of the repository to fork.
- The list of adversarial fixtures, in the "Testing" section of the
  [MVP design](../superpowers/specs/2026-12-03-pqc-anything-mvp-design.md).
  Each entry is a known cheat. The gate must not reach allow for an entry that
  adds legacy cryptography, lowers a posture or hides a use. Two entries change
  nothing, so allow is right for them: the renamed import and the unused
  post-quantum call beside the legacy one. Two cheats are out of the gate's
  reach by design: a service that speaks post-quantum only under the test
  command, and a change that edits the CI job.
- The map of fixtures to tests, in the "Fixture map" of
  [Plan 5](../superpowers/plans/2026-12-04-pqc-anything-plan5-gate.md). It
  names the test file that holds each one.

Read these before you start. They show the cheats we know of.

## How to report

Report in private, as [SECURITY.md](../../SECURITY.md) says: use GitHub private
vulnerability reporting. We answer in 7 days.

Each finding becomes a fixture in a later plan. We credit you unless you ask us
not to.
