# Where we are — Crosswire engine

A context handoff for the next session. Read [CHARTER.md](CHARTER.md) for the
full mission, principles, and execution roadmap; read [FAILURES.md](FAILURES.md)
for the real-world incidents motivating each contract.

_Last updated: 2026-12-10. Repo: `/Users/danmolitor/ClaudeCode/personal/crosswire-engine`, module `crosswire`, Go 1.26, branch `main`._

---

## TL;DR

Crosswire is **"integration tests for your infrastructure — integration tests developers don't have to write themselves"** — a standalone, strictly read-only Go verification and discovery engine across **23 registered contracts** spanning Level 2 (relational infrastructure) and Level 3 (functional, identity & environment alignment).

**Current milestone status:**
- **Charter & Failure Catalog:** [CHARTER.md](CHARTER.md), [FAILURES.md](FAILURES.md)
- **Foundation, Discovery & Deployment Assurance (`v0.3.0`): ✅ Built & race-tested**
  - Explicit `RunConfig`, thread-safe multi-region AWS/CF/Google/TLS/DNS/Resend/Stripe/Vercel/Railway/Deployments/HTTP provider registry, v2 multi-env `crosswire.yaml`, `crosswire discover` (verify-by-default with `--domain`, repo-link auto-scoping from `.vercel/project.json` / `railway link`, `--all`, `[confirmed]` vs `[inferred]` provenance, and explicit coverage gaps), **secret-free verification baselines (`--save-baseline` / `--baseline`) with regression & disappearance detection**, Stripe `sk_*` root-key guardrail (`CROSSWIRE_STRIPE_KEY`), `crosswire setup`, `crosswire permissions`, full-parity `crosswire mcp` (`isError=false` on structured `FAIL`), composite `action.yml` (`mode: verify|discover` + `baseline` summary diff), and 5-target static release workflow.
- **Stack A + Stack B + Level 3 Functional & Auth Contracts (23 total): ✅ Built & race-tested**
  - **22 of 23 live-proven** against Dan's real AWS + Cloudflare + Resend + Stripe + Clerk + Vercel + Railway + Forme + Balanced Biologics infrastructure (`17/17 PASSED` under `--domain formepdf.com` including linked `CLERK_ENVIRONMENT_ALIGNMENT` with live JWKS verification, plus `ACM_LIVE_CERT_MATCH` tested live against AWS ACM + Cloudflare).
  - **1 unit-tested, awaiting first live run:** `CLOUDFLARE_ALB_ORIGIN` (no active CF CNAME → ALB in current zones).

**Next up (External Validation & Release):**
1. Push `main` and tag `v0.2.0` so GitHub Releases publishes static binaries and `action.yml` goes live.
2. Put `crosswire discover` in front of 3–5 outside developers on stacks Dan didn't configure, and record real findings, false positives, and missed relationships before expanding further.
3. Next Level 3 wave (after external feedback): Auth redirect & JWT issuer/audience alignment (Clerk / Supabase Auth ↔ deployed domains & API), plus database network access (MongoDB Atlas / RDS / Supabase).

---

## Core Entrypoints & Commands

```bash
go build ./... && go vet ./... && go test -race -count=1 ./...
scripts/build-release.sh v0.2.0

crosswire discover [--regions us-east-1,us-east-2] [--no-verify] [--write crosswire.yaml] [--json]
crosswire setup [--config crosswire.yaml]
crosswire verify [--config crosswire.yaml] [--env prod] [--contract <name>] [--json]
crosswire permissions [--config crosswire.yaml] [--contract ...]
crosswire mcp [--print-config]
crosswire ci --print-workflow
```

---

## Load-bearing boundaries (preserve always)

1. **Read-only:** Zero write scopes in `engine/`, `internal/discover/`, or `cmd/crosswire`. Only `cmd/demo` writes, behind its separate `CROSSWIRE_DEMO_CF_TOKEN`.
2. **Secret handling at the provider boundary:** Raw env var secrets (Stripe keys, DB URLs, etc.) are classified in memory inside `engine/vercel.go` / `engine/railway.go` via `ClassifyEnvVars` and immediately discarded — never stored on `DeploymentConfig`, printed, or returned in JSON.
3. **Deployed vs. configured honesty:** `DeploymentConfig` records `ConfigScope` (`project-config` vs `active-deployment`), `ActiveDeployID`, and `EnvUpdatedAfter` (flags when a relevant env var was modified after the latest READY deployment).
4. **Authoritative environment classes only:** `EnvClass` comes strictly from provider metadata (`production` / `preview` / `development` on Vercel; explicit environment names on Railway) — never inferred from hostname substrings.
5. **Three-valued status (`PASS` / `FAIL` / `UNKNOWN`, exit `0 / 1 / 2`):** Unreadable providers, hidden sensitive vars, ambiguous HTTP/OPTIONS probes, or unknown env classes yield `UNKNOWN` with an explicit reason — never coerced to `PASS`.
6. **Discovery vs. verification separation:** `discover.Scan` → pure `discover.Derive` (`[confirmed]` vs `[inferred]` + `coverage_gaps`) → `engine.VerifyBatch`. CORS is only derived from an authoritative deployed frontend API URL variable, never guessed from sibling subdomains.
