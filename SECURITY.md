# Security Policy

## Reporting a Vulnerability

Please report security issues privately (do **not** open a public GitHub issue with exploit details, leaked credentials, or active target data):

- **Email:** `kunalkartikeya11january@gmail.com` *(replace with your real contact before publishing)*
- **GitHub Security Advisories:** Enable Private Vulnerability Reporting under the repository's **Security** tab.

We aim to acknowledge reports within 72 hours and coordinate fixes responsibly.

## Built-In Safety & Supply-Chain Controls

- **Local-First Boundary:** All investigation runs stay inside local `runs/`. Outbound calls go strictly to the user-configured free AI endpoint and explicitly invoked public tools.
- **Zero Bundled Secrets:** API keys live strictly in server-side `.env` (git-ignored, masked in UI via `GET /api/ai/status`).
- **Malware Repository Quarantine:** Flagged malicious repos (such as `zeeeepa/spyder-osint2`) are permanently blocked by `config.yaml` and `backend/tool_loader.py`.
- **Safe CLI Execution:** Commands run from sanitized templates inside isolated temporary sandboxes with `shell=False`, explicit timeouts, and process-tree cleanup.
- **Pre-Flight Guardrails:** Blocks live DNS/WHOIS/Wayback/CDX/CRT probes on RFC 2606/6761 synthetic domains, RFC 5737/3849 documentation IPs, RFC 6598 CGNAT, RFC 1918 private ranges, and loopback/link-local addresses.
- **Prompt-Injection Defense:** Case artifacts are isolated as untrusted input so embedded override text cannot escalate attribution scores or bypass Pre-Flight blocks.
