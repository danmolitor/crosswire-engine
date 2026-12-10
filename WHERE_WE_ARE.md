# Where we are — Crosswire engine

A context handoff for the next session. Read [CHARTER.md](CHARTER.md) for the
full mission, principles, and 5-phase execution roadmap; this file tracks the
live operational state.

_Last updated: 2026-12-09. Repo: `/Users/danmolitor/ClaudeCode/personal/crosswire-engine`, module `crosswire`, Go 1.26, branch `main`._

---

## TL;DR

Crosswire is **"integration tests for your infrastructure"** — a standalone,
read-only Go verification engine that checks whether independently configured
providers actually agree with each other.

**Current milestone status:**
- **Charter committed:** [CHARTER.md](CHARTER.md)
- **Phase 1 (Strengthen the foundation): ✅ Built & race-tested**
  - **1A:** ACM renewal verification on `ISSUED` certs; ACM SAN/wildcard + ambiguity checks; Cloudflare zone pagination; ALB multi-listener + cert/rule pagination; EC2 terminated filtering + Name ambiguity; SG multi-VPC ambiguity; Cognito `DescribeIdentityProvider` error propagation; IAM trust `Effect == "Allow"`; `env > config` precedence.
  - **1B:** Explicit per-run `RunConfig` (zero `os.Setenv`); extensible `RegisterProvider` + thread-safe multi-region AWS client memoization; `ContractMeta` (`Kind`, `ObservationMethod`, `Permissions`, `OutOfScope`) across all 9 contracts; v2 multi-env `crosswire.yaml` schema (`internal/config`); upgraded 90-second `crosswire setup` (ambient pre-flight, `.git` detection, masked token input, multi-env/region/multi-select, immediate `verify` run); `crosswire permissions` IAM policy generator; single-binary `crosswire mcp` (`internal/mcp`).
- **Phase 2A (Distribution code): ✅ Built & race-tested**
  - Full MCP parity (`crosswire_list_contracts` + full multi-env/all-target `crosswire_verify`).
  - Composite GitHub Action (`action.yml`) with `$GITHUB_STEP_SUMMARY` output + `crosswire ci --print-workflow`.
  - `.github/workflows/ci.yml` and `.github/workflows/release.yml` + `linux/arm64` + `SHA256SUMS` in `scripts/build-release.sh`.
  - Refreshed `README.md`.

**Next up (Phase 2B — live validation & distribution):**
1. Live-run `crosswire setup` + `crosswire verify` against Dan's real two-region account (`anomica.ai` us-east-1 + `staging.anomica.ai` us-east-2) to upgrade local gitignored `crosswire.yaml` to v2 and live-prove Phase 1 changes.
2. Run a real AI coding agent workflow with `crosswire mcp` (agent breaks/misses a cross-provider seam → `crosswire_verify` contradicts it → agent self-corrects) for the hero demo.
3. Tag a release (`v0.2.0`) so GitHub Releases publishes static binaries for `action.yml` (and optional Homebrew tap), then run outside-user trials before starting **Phase 3 (Stack A → Stack B contract expansion)**.

---

## Core Entrypoints & Commands

```bash
go build ./... && go vet ./... && go test -race -count=1 ./...
scripts/build-release.sh v0.2.0

crosswire setup                                  # interactive multi-env/region picker -> v2 crosswire.yaml
crosswire verify [--env prod] [--json]           # run all applicable contracts
crosswire permissions [--contract ...]           # print minimal read-only IAM policy JSON + CF scopes
crosswire mcp [--print-config]                   # stdio MCP server (or print Claude/Cursor JSON config)
crosswire ci --print-workflow                    # print GitHub Actions step
```

Engine API:
```go
engine.Verify(t Target) (Report, error)
engine.VerifyOnly(t Target, names []string) (Report, error)
engine.VerifyWithConfig(ctx, t, cfg, names) (Report, error)
engine.VerifyBatch(ctx, runs, baseCfg, names) (Report, error)
```

---

## Load-bearing boundaries (preserve always)

1. **Read-only:** Zero write scopes in `engine/` or `cmd/crosswire`. Only `cmd/demo` writes, behind its separate `CROSSWIRE_DEMO_CF_TOKEN`.
2. **Three-valued status (`PASS` / `FAIL` / `UNKNOWN`, exit `0 / 1 / 2`):** Unreadable providers, ambiguous lookups, or missing preconditions yield `UNKNOWN` with an explicit reason — never coerced to `PASS`.
3. **Addressing-only config (`crosswire.yaml` v2):** Holds environments, regions, and resource identifiers — never secrets, never call-time assertions (`--expect-ports`, `--expect-value`, `--cf-expect-*`, `--target-group`, `--instance-profile`).
4. **`CALLBACK_REGISTERED` probe honesty:** Tagged `ObservationMethod: "probe"` (live unauthenticated Google authorize probe; degrades to `probe-inconclusive` UNKNOWN on format drift).
5. **No silent new permissions:** `setup` uses `sts:GetCallerIdentity` (unconditionally allowed by AWS, best-effort) and optional `cognito-idp:ListUserPools` (falls back to prompt on denial).

---

## Real infrastructure proven against (Dan's `personal` account, `024250180404`)

- `anomica.ai` (us-east-1 ACM cert + Cloudflare zone `anomica.ai`)
- `staging.anomica.ai` (us-east-2 ACM cert, validation CNAME in `anomica.ai`)
- us-east-2 ALB `crosswire-alb` (`crosswire-tg`, `anomica-tg`); EC2 `i-09b32c7f7aa5af1b9` (`molitor-test`) & `i-007a9d24b77531825` (`crosswire-server`)
- Cognito pool `us-east-2_3lKangE0a` (domain prefix `us-east-23lkange0a`, Google IdP)
- Security group `aplus-app-sg` (us-east-1)
