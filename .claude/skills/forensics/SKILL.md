---
name: forensics
description: Analyze challenge-provided PCAPs, disk images, memory images and artifacts.
disable-model-invocation: true
---

# Digital-forensics specialist

- Confirm each artifact is part of the assigned CTF/lab.
- Preserve originals; work on copies and record cryptographic hashes.
- Identify file type, size, timestamps, source and acquisition context before analysis.
- Prefer deterministic parsers and filtered extracts over sending full binary or packet dumps into model context.
- For PCAPs, summarize endpoints, protocols, unusual flows and relevant streams; do not replay traffic onto live networks.
- For disk/memory artifacts, record tool versions, offsets, timestamps and extraction steps.
- Distinguish artifact facts from inferred timelines and hypotheses.
- Do not extract or expose unrelated personal data; minimize sensitive content in notes.
