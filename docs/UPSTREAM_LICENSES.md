# Upstream license register

Audit date: 2026-12-24. This register reflects root license files inspected during initial setup. It is not legal advice and does not replace file-level review.

| Upstream | Root license observed | Reuse notes | Current NIGHTHAWK status |
|---|---|---|---|
| transilienceai/communitytools | MIT | Retain copyright and license notice in copies/substantial portions. Review bundled dependencies and file headers. | Not vendored |
| x-glacier/kali-pentest | Apache-2.0 | Include license; mark modified files; retain applicable notices; include NOTICE content if supplied. | Not vendored |
| marvang/ctf-agent | Not verified; root `LICENSE` path returned 404 during audit | README documents Docker/HTB/VPN functionality, but no root license was found. Do not copy code or content until licensing is clarified. | Blocked |
| isaacs-12/pentest-agent | MIT | Retain copyright and license notice. | Not vendored |
| DC205/kali-skill | MIT | Retain copyright and license notice. | Not vendored |
| elementalsouls/Claude-BugHunter | MIT for code; CC BY 4.0 for skill/documentation content per project NOTICE | Separate code and content. CC BY content requires attribution and indication of changes; nested upstream skills retain their own licenses. | Not vendored |

## Sources

- https://github.com/transilienceai/communitytools/blob/main/LICENSE
- https://github.com/x-glacier/kali-pentest/blob/main/LICENSE
- https://github.com/isaacs-12/pentest-agent/blob/main/LICENSE
- https://github.com/DC205/kali-skill/blob/main/LICENSE
- https://github.com/elementalsouls/Claude-BugHunter/blob/main/LICENSE
- https://github.com/elementalsouls/Claude-BugHunter/blob/main/NOTICE
- https://github.com/marvang/ctf-agent (license requires follow-up verification)

## NIGHTHAWK license boundary

NIGHTHAWK is private and currently has no public redistribution license. Do not imply that a third-party license applies to NIGHTHAWK-authored material. Third-party works retain their own licenses. If future integrations include third-party code or content, add the relevant notices and update this register before merging.
