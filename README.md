# Crosswire

**Integration tests for your infrastructure.**

Every vendor dashboard can look green while your system is broken. Crosswire independently reads live state from two (or more) providers and verifies whether they actually **agree with each other** — from your terminal, your CI pipeline, or your AI coding agent.

* **Read-only & local-first:** Single static binary. Never mutates infrastructure. No hosted control plane, no telemetry, secrets redacted by default.
* **Complements IaC and monitoring:** Terraform checks whether a provider matches your state file. Monitoring watches runtime symptoms. Crosswire checks whether **Provider A and Provider B agree in live reality** — whether configured by Terraform, vendor consoles, CI, or an AI agent.
* **Epistemically honest:** Every check returns `PASS`, `FAIL` (with a machine-readable failure mode + expected vs. observed evidence), or `UNKNOWN` (unreadable provider or unmet precondition — never coerced to `PASS`).

See [CHARTER.md](CHARTER.md) for the mission, engineering principles, and roadmap, and [FAILURES.md](FAILURES.md) for the real-world production incidents motivating each contract.

---

## Quickstart (90 seconds)

### 1. Install the single binary

Download a prebuilt static binary from GitHub Releases (`darwin-arm64`, `darwin-amd64`, `linux-amd64`, `linux-arm64`, `windows-amd64.exe`), or build from source (Go 1.26+):

```bash
go install github.com/danmolitor/crosswire-engine/cmd/crosswire@latest
crosswire --version
```

One binary gives you everything: `crosswire discover`, `crosswire setup`, `crosswire verify`, `crosswire permissions`, `crosswire mcp`, and `crosswire ci`.

### 2. Discover & verify in one command (zero config)

```bash
crosswire discover                                                      # discovers + verifies + shows coverage gaps (auto-scopes in linked repos; --all for all accounts)
crosswire discover --domain formepdf.com                                # scope to one project/domain (and linked backends)
crosswire discover --domain formepdf.com --save-baseline crosswire.baseline.json   # save secret-free baseline
crosswire discover --domain formepdf.com --baseline crosswire.baseline.json        # fail CI on regressions OR disappeared contracts
crosswire discover --regions us-east-1,us-east-2                        # scan multiple AWS regions
crosswire discover --no-verify                                          # inspect proposed contracts without evaluating
crosswire discover --write crosswire.yaml                               # discover, verify, and save secret-free v2 YAML
```

`crosswire discover` scans your ambient AWS credentials, Cloudflare zones/CNAMEs, and local `.github/workflows/*.yml` in parallel (strictly read-only), distinguishes **`confirmed`** relationships from **`inferred`** associations, evaluates every discovered contract through the deterministic verification engine, and reports explicit **coverage gaps**.

### 3. Or configure explicitly with interactive setup

```bash
crosswire setup
```

`crosswire setup`:
1. Detects your ambient local setup (`~/.aws` account, `CLOUDFLARE_API_TOKEN`, local `.git` repo & branch).
2. Lets you pick resources across **multiple environments and AWS regions** using the same read-only `Describe`/`List` calls the contracts use (never writes tokens or secrets to disk).
3. Writes a clean, secret-free `crosswire.yaml` (safe to commit) and offers to run your first live verification immediately.

### 3. Verify anytime

```bash
crosswire verify                                         # run all configured environments
crosswire verify --env prod                              # one environment
crosswire verify --env staging --contract acm-dns-validation
crosswire verify --json                                  # machine-readable report

# Call-time assertions & counterparts (never stored in crosswire.yaml):
crosswire verify --env prod --contract alb-routes-to-tg --target-group prod-tg
crosswire verify --env prod --contract ec2-instance-profile --instance-profile app-profile
crosswire verify --env prod --contract security-group-ports --expect-ports 22,443
```

Exit codes compose directly with CI and scripts:
* `0` — `PASS` (all providers readable, all contracts satisfied)
* `1` — `FAIL` (a contract broke — real mismatch with structured `failure_mode`)
* `2` — `UNKNOWN` (unreadable provider, missing flag, or ambiguous lookup — never treated as a pass)

### 4. Print minimal read-only IAM policy & token scopes

```bash
crosswire permissions                                    # tailored to your crosswire.yaml
crosswire permissions --contract acm-dns-validation,callback-registered
```

Outputs a copy-pasteable minimal read-only AWS IAM Policy JSON and Cloudflare token scopes (`zone:read`, `dns:read`).

---

## Wire into your AI coding agent (MCP)

Stop trusting an agent when it says *"✅ AWS and Cloudflare are configured!"*

Print a ready-to-paste MCP config for Claude Code, Cursor, or any MCP host:

```bash
crosswire mcp --print-config
```

```json
{
  "mcpServers": {
    "crosswire": {
      "command": "crosswire",
      "args": ["mcp"]
    }
  }
}
```

`crosswire mcp` exposes two read-only tools over stdio:
* **`crosswire_list_contracts`** — lists every registered contract, its kind (`relational` / `behavioral` / `assertion`), required & optional inputs, minimum permissions, out-of-scope boundaries, and configured environments in `crosswire.yaml`.
* **`crosswire_verify`** — runs the exact same `engine.VerifyBatch` as the CLI using `crosswire.yaml` and/or explicit per-call parameters, returning the full structured `Report` JSON (`isError: true` is reserved for tool execution errors; violated contracts return structured `FAIL` verdicts).

Tip — add one rule to your `CLAUDE.md` or agent instructions:
> *"After any DNS, TLS, IAM, ALB, or OAuth change, run `crosswire_verify`. Do not report success if any contract fails or is unknown."*

---

## Run in GitHub Actions (post-deploy & daily continuous verification)

Commit your secret-free `crosswire.yaml`, then run Crosswire after every deploy **and** on a daily schedule (to catch drift between deploys — like a deleted ACM renewal CNAME or a CAA change weeks before expiry):

```yaml
on:
  workflow_dispatch:
  schedule:
    - cron: "0 6 * * *" # daily continuous verification

jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Verify infrastructure contracts (Crosswire)
        uses: danmolitor/crosswire-engine@v0.3.0
        with:
          mode: discover
          domain: formepdf.com
          baseline: crosswire.baseline.json
          fail-on-unknown: "true"
        env:
          CLOUDFLARE_API_TOKEN: ${{ secrets.CLOUDFLARE_API_TOKEN }}
          CROSSWIRE_STRIPE_KEY: ${{ secrets.CROSSWIRE_STRIPE_KEY }}
```

The action downloads the static binary, verifies your stack (either `mode: verify` with `crosswire.yaml` or `mode: discover` with `domain`), optionally diffs against a committed `crosswire.baseline.json` to catch regressions and **disappeared contracts**, exports `status` (`PASS` / `FAIL` / `UNKNOWN`) and `exit-code` (`0` / `1` / `2`), and posts a Markdown verdict table to `$GITHUB_STEP_SUMMARY`. Run `crosswire ci --print-workflow` for a copy-paste snippet.

---

## Targets file (`crosswire.yaml`, schema v2)

`crosswire.yaml` holds **addressing only** across environments and regions — no secrets and no caller-asserted expected values. Precedence is always **`CLI flags > shell env vars > environment block > defaults`**.

```yaml
version: 2

defaults:
  aws:
    profile: default
    region: us-east-1
  cloudflare:
    zone: example.com
  github:
    repo: your-org/your-repo

environments:
  prod:
    aws:
      region: us-east-1
    github:
      branch: main
    domains:
      - name: example.com
        alb: prod-alb
    albs:
      - name: prod-alb
    cognito_pools:
      - pool_id: us-east-1_xxxxx

  staging:
    aws:
      region: us-east-2
    github:
      branch: staging
    domains:
      - name: staging.example.com
        alb: staging-alb
    albs:
      - name: staging-alb
```

See [crosswire.example.yaml](crosswire.example.yaml) for all supported resource sections.

---

## Contracts (23 implemented)

| Contract | Kind | Method | Providers | Target keys | Failure modes |
|---|---|---|---|---|---|
| `API_ENDPOINT_ALIGNMENT` | Relational | API | Deployments (Vercel/Railway) ↔ TLS | `deployment` (+ `api-var`, `target-deployment`) | `local-target-in-prod` · `insecure-api-url` · `cross-env-target` + TLS failure modes |
| `FRONTEND_API_CORS` | Behavioral | Probe | HTTP `OPTIONS` preflight | `frontend-origin` + `api-url` (+ `cors-method`, `cors-headers`, `cors-credentials`) | `cors-origin-rejected` · `cors-origin-mismatch` · `cors-wildcard-with-creds` · `cors-credentials-not-allowed` · `cors-method-not-allowed` · `cors-headers-not-allowed` · `endpoint-5xx` |
| `CLERK_ENVIRONMENT_ALIGNMENT` | Relational | API | Deployments ↔ Clerk TLS/JWKS | `deployment` (+ `peer-deployment`) | `clerk-test-key-in-production` · `clerk-live-key-in-nonprod` · `clerk-mode-mismatch` · `clerk-instance-mismatch` · `clerk-jwks-unavailable` + TLS failure modes |
| `STRIPE_ENVIRONMENT_ALIGNMENT` | Relational | API | Deployments (Vercel/Railway) | `deployment` (+ `peer-deployment`) | `test-key-in-production` · `live-key-in-nonprod` · `stripe-mode-mismatch` *(prefix-only in-memory classification; raw secrets never leave adapter)* |
| `EMAIL_SENDER_ALIGNMENT` | Relational | API | Deployments ↔ Resend | `deployment` (+ `sender-domain`) | `sender-domain-not-in-resend` · `sender-domain-unverified` |
| `ACM_DNS_VALIDATION` | Relational | API | AWS ↔ Cloudflare | `domain` | `missing` · `proxied` · `mismatch` · `caa-blocked` *(issuance, renewal & CAA)* |
| `ACM_LIVE_CERT_MATCH` | Relational | Probe | AWS ACM ↔ Live TLS:443 | `domain` (+ `tls-host`) | `stale-cert-serving` · `live-cert-mismatch` + TLS failure modes *(catches renewed-but-not-loaded certs)* |
| `ACM_SNI_ATTACHMENT` | Relational | API | AWS (ACM ↔ ALB) | `domain` + `alb` | `listener-missing` · `not-attached` · `wrong-cert-serving` |
| `CLOUDFLARE_ALB_ORIGIN` | Relational | API | Cloudflare ↔ AWS ALB | `cf-record` + `alb` | `missing` · `wrong-origin` · `alb-not-active` *(absent ALB yields UNKNOWN)* |
| `RESEND_DNS_VERIFICATION` | Relational | API | Resend ↔ Cloudflare | `resend-domain` | `missing` · `proxied` · `mismatch` · `not-verified` |
| `VERCEL_CLOUDFLARE_DNS` | Relational | API | Vercel ↔ Cloudflare | `vercel-domain` | `missing` · `proxied` · `wrong-target` · `not-verified` |
| `RAILWAY_CLOUDFLARE_DNS` | Relational | API | Railway ↔ Cloudflare | `railway-domain` | `missing` · `proxied` · `mismatch` · `not-verified` |
| `STRIPE_WEBHOOK_REACHABILITY` | Relational | Probe | Stripe ↔ HTTPS/TLS | `stripe-webhook` (+ `tls-min-days`✳) | `webhook-disabled` · `insecure-url` · `endpoint-5xx` · `webhook-route-not-found` + TLS failure modes *(ambiguous HEAD 404 + OPTIONS without Allow: POST yields UNKNOWN)* |
| `DNS_DELEGATION_HEALTH` | Relational | API | Cloudflare ↔ Public DNS | `dns-zone` | `missing-ns` · `ns-mismatch` · `zone-not-active` |
| `EMAIL_AUTH_DNS` | Relational | API | Cloudflare DNS (MX/SPF/DMARC) | `email-domain` | `duplicate-spf` · `duplicate-dmarc` · `permissive-spf` · `missing-spf` · `missing-dmarc` · `invalid-dmarc` |
| `ALB_ROUTES_TO_TG` | Relational | API | AWS (ALB ↔ TG) | `alb` + `target-group`✳ | `no-rule-match` · `wrong-target-group` |
| `EC2_INSTANCE_PROFILE` | Relational | API | AWS (EC2 ↔ IAM) | `ec2` + `instance-profile`✳ | `none-attached` · `wrong-profile-attached` |
| `GITHUB_OIDC_ASSUMES_ROLE` | Relational | API | GitHub Workflow ↔ AWS IAM | `iam-role` + `github-repo` (+ `github-branch`, `github-workflow`) | `missing-id-token-permission` · `workflow-role-mismatch` · `provider-not-configured` · `trust-policy-missing-repo` · `wrong-branch-scope` · `wrong-subject-scope` |
| `CALLBACK_REGISTERED` | Relational | Probe | AWS Cognito ↔ Google | `cognito-pool` | `not-registered` *(live unauthenticated Google authorize probe)* |
| `TLS_LIVE_PRESENTATION` | Behavioral | Probe | TLS:443 | `tls-host` (+ `tls-min-days`✳) | `handshake-failed` · `cert-expired` · `cert-expiring-soon` · `hostname-mismatch` · `untrusted-chain` |
| `DNS_CNAME` | Assertion | API | Cloudflare | `cf-record` + `cf-expect-target`✳ (+ `cf-expect-proxied`✳) | `missing` · `wrong-target` · `proxy-mismatch` |
| `SECURITY_GROUP_PORTS` | Assertion | API | AWS | `security-group` + `expect-ports`✳ | `unexpected-port` · `missing-port` |
| `SSM_PARAMETER` | Assertion | API | AWS | `ssm-param` + `expect-value`✳ | `missing-parameter` · `value-mismatch` *(values always redacted)* |

Environment variables automatically picked up by `crosswire discover` and `crosswire verify` (all read-only):
`~/.aws` (`AWS_PROFILE`, `AWS_REGION`), `CLOUDFLARE_API_TOKEN`, `RESEND_API_KEY`, `CROSSWIRE_STRIPE_KEY` (read-only `rk_*` restricted key; `sk_*` root keys are refused), `VERCEL_TOKEN` (optional `VERCEL_TEAM_ID`; falls back to local `vercel login`), `RAILWAY_API_TOKEN` / `RAILWAY_TOKEN` (falls back to local `railway login`).

✳ = call-time flag, intentionally absent from `crosswire.yaml`.

See [crosswire-contract-spec.md](crosswire-contract-spec.md) for the scar-tissue rationale and planned contracts.

---

## Architecture

One verification core (`engine.VerifyBatch` / `engine.VerifyWithConfig` / `engine.Verify`) powers every interface:

```text
engine/                 Core verification engine (read-only, concurrent, multi-region)
  config.go             RunConfig — explicit per-run scope & execution options (zero os.Setenv)
  providers.go          Extensible provider registry + thread-safe multi-region AWS/CF/Google memoization
  registry.go           Contract interface, ContractMeta, registry
  verify.go             Verify / VerifyOnly / VerifyWithConfig / VerifyBatch
  contract_*.go         Pure comparison + UNKNOWN-gating judges + ContractMeta per contract
  acm.go, alb.go, ...   Read-only provider readers (paginated, ambiguity-safe)
internal/
  config/               v2 multi-environment crosswire.yaml loader & local .git detector
  mcp/                  MCP stdio server (crosswire_list_contracts + crosswire_verify)
cmd/
  crosswire/            Single binary CLI: verify, setup, permissions, mcp, ci
  crosswire-mcp/        Thin compatibility wrapper over internal/mcp
  demo/                 Isolated "agent lies, Crosswire catches it" demo harness (only writer; separate token)
action.yml              Composite GitHub Action with $GITHUB_STEP_SUMMARY output
```

## Development

```bash
go build ./... && go vet ./... && go test -race -count=1 ./...
scripts/build-release.sh v0.2.0
```
