# NIGHTHAWK 1.2.0

## Evidence-backed candidate triage

- Added a case-local candidate registry without changing the case schema version or existing task/action/evidence records.
- Added deterministic ranking by exact/close/unknown version match, authentication requirement and previous failures.
- Added evidence/fact basis fingerprints to prevent repeat consideration with unchanged support.
- Added three-strike quarantine and reviewed outcome history.
- Added automatic creation of a deduplicated, approval-required deeper-enumeration task when no candidate remains eligible.
- Added candidate commands: candidate-add, candidate-list, candidate-next, candidate-basis and candidate-result.
- Added candidate status and attempt history to Markdown reports.
- Added unit tests for ranking, retry gating, evidence changes, quarantine, duplicate keys and enumeration fallback.

This release adds candidate triage and planner feedback. It does not add exploit execution, reverse-shell handling or automated privilege escalation.
