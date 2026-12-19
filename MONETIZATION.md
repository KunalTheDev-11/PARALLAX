# PARALLAX Commercialization & Open-Core Monetization Blueprint

> **Reality Check:** Software alone does not generate revenue automatically. This document outlines the proven **open-core business model** used by leading OSINT/CTI companies (SpiderFoot HX, Maltego, OpenCTI/Filigran, ProjectDiscovery Cloud, Shodan) plus the exact launch steps required to turn PARALLAX v2.0 into a sustainable product.

---

## 1. Pricing & Product Architecture (Recommended Open-Core Tiers)

| Tier | Target Buyer | Price Guide | Included Value |
|---|---|---:|---|
| **Community (MIT)** | Individual researchers, students, OSS community | **\$0 / forever** | Local Web UI + CLI, 20,454 free tools, Pre-Flight guardrails, BYO free Gemini/Groq/Ollama key, standalone `graph.html` export |
| **PARALLAX Pro** *(Cloud / Team Desktop)* | Freelance investigators, journalists, small SOC/brand-protection teams | **\$29–\$49 / seat / mo** | Managed cloud workspaces (zero setup), scheduled target monitoring & drift alerts, multi-case link graph correlation, white-label PDF/DOCX executive reports, team annotations, encrypted artifact vault, managed rate-limit proxy pool |
| **PARALLAX Enterprise** | Enterprises, due-diligence firms, MSSPs, legal/compliance teams | **\$500–\$2,500+ / mo** *(annual)* | Self-hosted air-gapped Docker/Helm image, SSO/SAML & RBAC, immutable SOC 2 audit logs, signed SBOM & security SLA, custom internal connector plugins (Splunk/MISP/Jira/Elastic), dedicated onboarding & analyst training |
| **Add-On Services & Data Packs** | Agencies & corporate buyers | **Custom / Usage** | Opt-in commercial API connector packs (BYO licensed Shodan/Censys/breach keys outside the free core), managed OSINT due-diligence briefs, bespoke investigation workflows |

*Keep the MIT Community edition genuinely complete and free — it drives trust, GitHub stars, community tool PRs, and inbound Pro/Enterprise demand.*

---

## 2. Pre-Launch Must-Do Checklist (Before Accepting Money)

1. **Rotate Your Gemini API Key (Urgent):** If an API key was ever pasted into chat logs or development transcripts, revoke and regenerate it in Google AI Studio before publishing.
2. **Replace Placeholder Links:** Update `YOUR_ORG` in `pyproject.toml`, `security@YOUR_DOMAIN.example` in `SECURITY.md`, and add your real website/contact details in `README.md`.
3. **Create Clean Public Git Repo:** Initialize Git in your sanitized export, push to GitHub/GitLab, verify `.github/workflows/ci.yml` passes green, and cut release tag `v2.0.0`.
4. **Legal & Payment Processor Readiness:**
   - Incorporate / register billing entity and set up **Stripe / Paddle / LemonSqueezy**.
   - Publish counsel-reviewed **Terms of Service**, **Privacy Policy**, **Refund Policy**, and **Acceptable Use Policy** (adapted from [`ETHICS.md`](ETHICS.md)) — payment processors scrutinize OSINT tools carefully, so emphasize *public-source defensive intelligence, threat triage, and corporate due diligence*.
5. **High-Converting Landing Page & Demo Assets:**
   - Record a crisp 90-second demo video showing: Plain-English paste + image upload → Live Pre-Intake Radar → 20,454-tool scan → Split Report Studio + interactive `graph.html` + Chat with Gemini.
   - Host one sanitized public sample (`samples/SAMPLE_REPORT_MERIDIAN_FINAL.md` & `samples/SAMPLE_GRAPH_MERIDIAN_FINAL.html`) as live proof of guardrail rigor.
6. **Build First Paid MVP Feature (Fastest Path to First \$1k MRR):**
   - Start with **hosted zero-setup PARALLAX Pro + scheduled monitoring alerts + white-label PDF report export** rather than building billing before validating 5–10 paying early design partners.
7. **Distribution Channels:**
   - GitHub launch + *Show HN* (Hacker News) highlighting the **20,454 free tools + Pre-Flight hallucination/IDN/DST guardrails** benchmark.
   - Post real case-study breakdowns (public historical/CTF challenges) on X/LinkedIn/Substack/r/OSINT and r/netsec.
   - Offer 10–20% affiliate/partner share to OSINT trainers and boutique threat-intel consultants.
