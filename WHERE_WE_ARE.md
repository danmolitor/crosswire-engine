# Where we are — Crosswire engine

A context handoff for the next Claude Code session. Read this first; it captures
the state, the load-bearing decisions, and the working norms that aren't obvious
from the code alone.

_Last updated: 2026-09-03. Repo: `/Users/danmolitor/ClaudeCode/personal/crosswire-engine`, module `crosswire`, Go 1.25, branch `main`._

---

## TL;DR

Crosswire is an infrastructure verification tool. It independently reads real
state from two (or more) providers and checks whether they actually **agree with
each other**, instead of trusting that each vendor's console looks fine on its
own. This repo is the backend core — a Go module, no UI.

**Status: 9 contracts built, all live-proven (real PASS *and* real FAIL) against
real infrastructure.** A CLI, a minimal MCP tool, a demo harness, an interactive
`setup` picker, cross-compiled release binaries, and a targets config file all
exist and work. It's ready to hand the AWS/Cloudflare/Cognito verification path
to a first outside user (two caveats below).

This is a **separate repo from the original Wails desktop app** (`../crosswire`),
which is archived/reference. The engine is the product; everything is a thin
shell over one function.

---

## The one function

```go
engine.Verify(t engine.Target) (engine.Report, error)      // all applicable contracts
engine.VerifyOnly(t engine.Target, names []string) (Report, error)  // selected contracts
```

Everything — CLI, MCP tool, future CI action, future dashboard — calls this and
nothing else. **Never duplicate this logic.** A `Target` is a `map[string]string`
of addressing keys (`domain`, `alb`, `cognito-pool`, …).

Read flow inside `Verify`: select contracts whose `RequiredKeys()` are all
present → read each needed provider **once** (shared, memoized) → evaluate each
contract → fold into an overall status.

---

## The 9 contracts (all ✅ live-proven)

| Name | Providers | Target keys | Failure modes |
|---|---|---|---|
| `ACM_DNS_VALIDATION` | AWS → Cloudflare | `domain` | missing · proxied · mismatch |
| `ACM_SNI_ATTACHMENT` | AWS | `domain`+`alb` | listener-missing · not-attached · wrong-cert-serving |
| `ALB_ROUTES_TO_TG` | AWS | `alb`+`target-group`✳ | no-rule-match · wrong-target-group |
| `EC2_INSTANCE_PROFILE` | AWS | `ec2`+`instance-profile`✳ | none-attached · wrong-profile-attached |
| `GITHUB_OIDC_ASSUMES_ROLE` | AWS | `iam-role`+`github-repo`(+`github-branch`) | provider-not-configured · trust-policy-missing-repo · wrong-branch-scope |
| `DNS_CNAME` | Cloudflare | `cf-record`+`cf-expect-target`✳(+`cf-expect-proxied`✳) | missing · wrong-target · proxy-mismatch |
| `SECURITY_GROUP_PORTS` | AWS | `security-group`+`expect-ports`✳ | unexpected-port · missing-port |
| `SSM_PARAMETER` | AWS | `ssm-param`+`expect-value`✳ | missing-parameter · value-mismatch |
| `CALLBACK_REGISTERED` | AWS → Google | `cognito-pool` | not-registered |

✳ = a **call-time flag, never config** (see the intent boundary below).

Each contract file (`engine/contract_*.go`) has a pure `XContract(...)` function
(the comparison, unit-tested) and a `judgeX(...)` gate (readability/precondition
→ UNKNOWN with a reason). Readers are `engine/{acm,alb,ec2,iam,ssm,securitygroup,targetgroup,cloudflare,cognito,googleprobe}.go`.

---

## Load-bearing decisions & boundaries (do not casually cross these)

1. **Everything the engine does is read-only.** Contract credentials are
   read-only scopes. The *only* code that writes to a provider is `cmd/demo`
   (its own separate write-scoped token, `CROSSWIRE_DEMO_CF_TOKEN`). If a task
   tempts you to add write/modify permission to a reader, stop.

2. **Three-valued status: PASS / FAIL / UNKNOWN.** An unreadable provider or
   unmet precondition is **UNKNOWN with a reason — never coerced to PASS**, never
   a silent skip. Overall = FAIL > UNKNOWN > PASS. CLI exit: 0 / 1 / 2.

3. **The config file (`crosswire.yaml`) holds addressing only — never intent.**
   "What exists and where" (domains, IDs, zones, profiles, resource names), never
   "what correct looks like." Expected values AND intended counterparts are
   call-time flags, structurally absent from the config schema:
   `--expect-ports`, `--expect-value`, `--cf-expect-target`, `--cf-expect-proxied`,
   `--target-group`, `--instance-profile`. **If you ever want to add an
   `expected_*` (or an intended counterpart) field to the config, STOP and flag
   it** — that's the declared-desired-state / config-management surface that was
   deliberately ruled out. The tripwire: intent moving from "passed at call time"
   to "a persisted file the user maintains."

4. **`CALLBACK_REGISTERED` is the one fragile contract — know why.** Google
   exposes no API to read a client's registered redirect URIs (the downloaded
   `client_secret.json` omits them; unlike Okta there's no read path). So its
   Google half is a **live, unauthenticated probe** of `accounts.google.com`'s
   authorize endpoint (`engine/googleprobe.go`): it replays exactly the anonymous
   request Cognito's "Sign in with Google" makes and classifies the response
   (markers derived empirically from recorded real responses — `signin/identifier`
   = registered, `redirect_uri_mismatch`/`signin/oauth/error` = not). It is the
   ONLY contract that parses a webpage, not a versioned API → it degrades to
   `probe-inconclusive` (UNKNOWN, never a false verdict) if Google changes format,
   and could trip bot-detection under future always-on monitoring. Still fully
   read-only. Superseded an earlier honest stopgap (`COGNITO_GOOGLE_IDP`) that
   only checked the Cognito half; that's deleted, its story survives as provenance
   in `crosswire-contract-spec.md`.

5. **No new IAM/permission requirements without flagging.** Setup's listers reuse
   the exact Describe/List actions the readers already use — with one exception:
   the Cognito pool picker uses `cognito-idp:ListUserPools`, which the readers
   do NOT use. It's therefore **optional with a fallback** (prompts for the pool
   id if listing isn't granted), so it never becomes a required permission.

6. **Hygiene: no deliberately-seeded test artifacts left in real accounts.**
   Throwaway resources created during testing (an SSM param, an IAM OIDC role)
   were torn down. Superseded code is deleted, not left commented/deprecated.

---

## `crosswire setup` (interactive picker)

Populates `crosswire.yaml` by listing real resources and letting the user pick,
one type at a time. **No relationship inference** (you pick each resource
yourself), addressing only, confirms before writing, preserves untouched
sections. Covers all three trial providers:

- **AWS** (profile/region from config or prompt): EC2 instances, load balancers,
  ACM certs, security groups → `ec2`/`alb`/`domain`/`security_group`.
- **Cloudflare**: prompts for `CLOUDFLARE_API_TOKEN` if unset (never writes it to
  disk — reminds you to export it), lists zones → `cloudflare.zone`.
- **Cognito**: lists pools (optional `ListUserPools`, else prompt), resolves the
  pool's hosted domain via `DescribeUserPool` → `cognito.pool_id`+`domain_prefix`.

Not covered by setup: GitHub OIDC (hand-edit, see open items).

---

## Build / run / test

```bash
go build ./... && go vet ./... && go test ./...     # all green
scripts/build-release.sh v0.1.0                      # 4 static binaries → dist/
                                                     # darwin-amd64/arm64, linux-amd64, windows-amd64.exe
crosswire --version                                  # sanity check (version injected via ldflags)
crosswire setup                                      # interactive picker → crosswire.yaml
crosswire verify --contract acm-dns-validation       # run one, addressing from config
crosswire verify                                     # run all applicable
```

MCP: `cmd/crosswire-mcp` (stdio, one tool `crosswire_verify`, params `domain`/
`alb`/`cognito_pool`). Demo: `cmd/demo` (the "agent claims success → Crosswire
catches it" harness; the only writer).

Test entrypoints: pure unit tests throughout `engine/*_test.go`. One guarded live
integration test: `CROSSWIRE_LIVE_PROBE=1 go test ./engine -run TestProbeGoogleRedirect_Live`.

---

## Credentials & env

- **AWS**: default chain (`~/.aws`), profile `personal`, account `024250180404`.
  Read-only Describe/List/Get across acm, ec2, elbv2, iam, ssm, cognito-idp.
- **Cloudflare**: `CLOUDFLARE_API_TOKEN` (Zone:Read + DNS:Read).
- **Google**: none — the probe is unauthenticated.
- **Demo only**: `CROSSWIRE_DEMO_CF_TOKEN` (DNS:Edit) — separate write token.
- `.env` (gitignored) holds these locally; `godotenv` auto-loads it. `crosswire.yaml`
  and `dist/` are also gitignored; `crosswire.example.yaml` is the committed template.

---

## Real infrastructure it's been proven against (Dan's `personal` account)

- **anomica.ai** — apex ACM cert (us-east-1, ISSUED); Cloudflare zone `anomica.ai`.
- **staging.anomica.ai** — ACM cert (us-east-2, ISSUED); its validation CNAME lives in the anomica.ai zone.
- **us-east-2**: ALB `crosswire-alb` (HTTPS:443 listener serving the staging cert, forwards to `crosswire-tg`; also `anomica-tg`); EC2 `i-09b32c7f7aa5af1b9` (`molitor-test`, has profile `anomica-ssm-i-09b32c7f7aa5af1b9`) and `i-007a9d24b77531825` (`crosswire-server`, no profile).
- **Cognito** pool `us-east-2_3lKangE0a` (domain prefix `us-east-23lkange0a`) with a Google IdP (client `1029279293160-akve…apps.googleusercontent.com`).
- **Security group** `aplus-app-sg` (us-east-1, ports 22/80/443) proved SECURITY_GROUP_PORTS.
- Torn down after use: an SSM param `/crosswire/throwaway-test`, and IAM role `crosswire-gha-test` (+ the GitHub OIDC provider was left in place, harmless). If you need to re-prove `GITHUB_OIDC_ASSUMES_ROLE` PASS or `SSM_PARAMETER`, recreate a throwaway.

---

## Open items (both known, both fine to leave)

1. **GitHub OIDC addressing in `setup`** — still hand-edited. Pure YAGNI; ~30 min
   to add when a real user needs it (list roles → `iam_role`; repo/branch already
   config; intended branch scope stays a call-time flag). Don't build ahead of need.
2. **macOS binary signing** — unsigned binaries hit Gatekeeper on other Macs.
   It's a *distribution* decision, not engineering: notarize (Apple Dev acct, add
   `codesign`/`notarytool` to the release script) **or** rely on
   `go install`/build-from-source (no Gatekeeper prompt — fine for the technical
   first users) **or** document the one-time `right-click → Open`. Current lean:
   sidestep for the first (technical) strangers; notarize only when there's a real
   Mac distribution channel.

---

## Deliberately NOT in scope

- Wails/UI (that's the archived `../crosswire` repo).
- Discovery / relationship-graph / inferring which resource pairs with which —
  every pairing is a human selection.
- Other providers not yet requested (Atlas `network-access`, Resend, Brevo).
- SSM-**executes-code** contracts (`hosts`/`runs-env`/`env-file`/`systemd-unit`)
  — `ssm:SendCommand` runs code on a box, not cleanly read-only; needs a posture
  decision before building.
- Google consent-screen status and Google registered-redirect-URIs-via-API — no
  API exists (see `crosswire-contract-spec.md` Part 3).

---

## Likely next work (when asked — none of it is queued)

- **MCP agent-loop**: wire Crosswire as an MCP tool inside a live agent loop so an
  agent gets contradicted *mid-task* — the bulletproof version of the demo harness.
- **Proof 2**: first outside users. Not a build task.
- The two open items above, if/when they matter.

---

## How this project is run (working norms — these matter as much as the code)

- **Flag, don't silently decide.** Near a boundary (a new permission, an
  intent-vs-addressing call, an assumption in the instruction that turns out
  false), stop and surface it rather than quietly building on it. This has caught
  real issues: the SSM read-only concern, the Google-has-no-API dead end, the
  `ListUserPools` permission the instruction wrongly assumed was already granted.
- **Prove it live.** Each contract got: real reader → real PASS → deliberately
  seeded real FAIL → (where relevant) fix/revert → false-positive check against
  something known-good. "Built but not live-proven" is stated honestly, not
  glossed as done.
- **Report faithfully.** Say what failed, what was skipped, what's uncertain.
  Don't smooth over rough edges — surface them (e.g. the first-run UX gaps found
  in the clean-machine test were reported and fixed, not hidden).
- **Commit discipline.** Small, well-messaged commits; co-author trailer; never
  commit secrets or `dist/` binaries.

Reference docs in-repo: `README.md` (user-facing), `crosswire-contract-spec.md`
(every contract's status + the sourced-from-real-scar-tissue rationale + the
deliberately-not-covered list).
