# Evidence-backed candidate triage

## Purpose

Candidate triage stores and ranks service hypotheses using facts and evidence already present in a NIGHTHAWK case. It does not execute candidate payloads or establish remote sessions.

## Candidate registration

Every candidate must reference at least one existing evidence item or memory fact. The record contains:
- stable candidate key and title;
- affected service;
- version match quality: exact, close or unknown;
- authentication requirement: none, required or unknown;
- evidence and memory references;
- rationale and validation history.

Ranking is deterministic. Exact version matches rank above close matches, which rank above unknown matches. Within the same version class, unauthenticated candidates rank above unknown and credentialed candidates. Failed validations lower the score.

## Retry and quarantine behavior

A failed or inconclusive candidate cannot be recorded again while its referenced evidence/fact fingerprint is unchanged. Add new evidence or memory references with the candidate-basis command to create a new basis for reconsideration. Three failed validations quarantine the candidate permanently within that case. A validated candidate is no longer eligible.

## Queue exhaustion

When no candidate is eligible, the candidate-next command creates an approval-required task in the enumeration phase. Its action key is derived from the current candidate state, so repeating the command does not create duplicate tasks for the same exhausted queue.

## Commands

~~~bash
nighthawk candidate-add --case runs/forest --key web-hypothesis \
  --title 'Version-specific web service hypothesis' --service http \
  --version-match exact --authentication none --evidence E001 --memory M001

nighthawk candidate-list --case runs/forest
nighthawk candidate-next --case runs/forest

nighthawk candidate-result --case runs/forest --candidate-id C001 \
  --outcome failed --reason 'The reviewed validation did not confirm the hypothesis.'

nighthawk candidate-basis --case runs/forest --candidate-id C001 --evidence E002 --memory M002
~~~

Candidate outcome records are reviewer-supplied findings. They do not represent automatic exploit execution or proof of a foothold.
