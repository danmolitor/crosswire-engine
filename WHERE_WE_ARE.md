# Where we are — Crosswire engine

A context handoff for the next session. Read [CHARTER.md](CHARTER.md) for the
full mission, principles, and execution roadmap; read [FAILURES.md](FAILURES.md)
for the real-world incidents motivating each contract.

_Last updated: 2026-12-10. Repo: `/Users/danmolitor/ClaudeCode/personal/crosswire-engine`, module `crosswire`, Go 1.26, branch `main`._

---

## TL;DR

Crosswire is **"integration tests for your infrastructure — integration tests developers don't have to write themselves"** — a standalone, strictly read-only Go verification and discovery engine across **21 registered contracts** spanning Level 2 (relational infrastructure) and Level 3 (functional & environment alignment).

**Current milestone status:**
- **Charter & Failure Catalog:** [CHARTER.md](CHARTER.md), [FAILURES.md](FAILURES.md)
- **Foundation & Distribution (Phases 1 & 2A): ✅ Built & race-tested**
  - Explicit `RunConfig`, thread-safe multi-region AWS/CF/Google/TLS/DNS/Resend/Stripe/Vercel/Railway/Deployments/HTTP provider registry, v2 multi-env `crosswire.yaml`, `crosswire discover` (verify-by-default with `[confirmed]` vs `[inferred]` provenance + explicit coverage gaps), `crosswire setup`, `crosswire permissions`, full-parity `crosswire mcp`, composite `action.yml`, and 5-target static release script.
- **Stack A + Stack B + Level 3 Functional Contracts (21 total): ✅ Built & race-tested**
  - **19 of 21 live-proven** against Dan's real AWS + Cloudflare + Resend + Vercel + Railway + Forme + Balanced Biologics infrastructure (`33 discovered contracts across 10 providers: 31 PASSED · 2 FAILED · 0 UNKNOWN`, plus live negative CORS verification).
  - **2 unit-tested, awaiting first live run:** `STRIPE_WEBHOOK_REACHABILITY` (needs restricted read-only `STRIPE_API_KEY=rk_live_...` with `Webhook Endpoints: Read`) and `CLOUDFLARE_ALB_ORIGIN` (no active CF CNAME → AWS ALB in current zones).

**Next up (External Validation & Release):**
1. Live-verify `STRIPE_WEBHOOK_REACHABILITY` with a restricted read-only `STRIPE_API_KEY` (`rk_live_...`).
2. Push `main` and tag `v0.2.0` so GitHub Releases publishes static binaries and `action.yml` goes live.
3. Put `crosswire discover` in front of 3–5 outside developers on stacks Dan didn't configure, and record real findings, false positives, and missed relationships before expanding further.
4. Next Level 3 wave (after external feedback): Auth redirect & JWT issuer/audience alignment (Clerk / Supabase Auth ↔ deployed domains & API), plus database network access (MongoDB Atlas / RDS / Supabase).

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
