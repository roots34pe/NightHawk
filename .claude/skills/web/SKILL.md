---
name: web
description: Investigate web services on an explicitly authorized CTF or lab target.
disable-model-invocation: true
---

# Web application specialist

- Confirm the case target and scope before any request. Do not expand to discovered third-party hosts without explicit authorization.
- Start with service identity, TLS details, status codes, headers, redirects, robots.txt, sitemap and application entry points.
- Use built-in http-headers and whatweb profiles only after explaining the request and receiving approval.
- Map routes and inputs before testing. Prefer low-rate, targeted checks over broad fuzzing.
- Record technology observations as facts only when supported by output. Keep vulnerability hypotheses separate.
- Validate authorization boundaries, authentication logic, input handling and file access only within the assigned lab.
- Never submit real credentials, exfiltrate data, persist, or perform destructive tests.
- Store raw responses in the ignored case evidence folder; redact cookies and authorization material from summaries.
