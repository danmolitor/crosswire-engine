# Crosswire Contract Specification

Source: `terravue` production infrastructure. Every entry below came from something that actually broke, not a hypothetical.

**Status legend**
- ✅ **Proven** — implemented, run against real infrastructure, produced a real PASS and a real FAIL
- 🔨 **Built** — implemented, unit-tested, wiring-verified against real AWS/Cloudflare, but not yet through the full seed-fail → fix → false-positive live cycle (usually because the matching real resource isn't available)
- 📋 **Specified** — modeled below, not yet built
- ⛔ **Deferred** — deliberately not covered, reason noted

Failure modes below follow the pattern established by `ACM_DNS_VALIDATION`: distinct states get distinct messages, never a generic FAIL. Where marked *(proposed)*, the failure-mode breakdown is a first draft to validate against real scar tissue when built, not a locked schema.

---

## Part 1 — Node Readers

*What a single resource is: existence + current state, one provider each.*

| # | Node type | Provider | Read scope | What it returns | Status |
|---|---|---|---|---|---|
| 1 | `ec2` | AWS | `ec2:DescribeInstances` | Exists, instance state, public IP, SSM agent reachability | 📋 |
| 2 | `instance-profile` | AWS | `iam:GetInstanceProfile` | Exists, attached role name/ARN | 📋 |
| 3 | `security-group` | AWS | `ec2:DescribeSecurityGroups` | Exists, inbound rules vs. intended port list | 📋 |
| 4 | `alb` | AWS | `elasticloadbalancing:DescribeLoadBalancers` | Exists, DNS name, provisioning state | 📋 |
| 5 | `target-group` | AWS | `elasticloadbalancing:DescribeTargetGroups` / `DescribeTargetHealth` | Exists, health check config, registered target count | 📋 |
| 6 | `acm-cert` | AWS | `acm:DescribeCertificate`, `acm:ListCertificates` | Exists, status (ISSUED/PENDING_VALIDATION/EXPIRED), SANs | ✅ *(single-domain path only — multi-SAN and wildcard matching untested)* |
| 7 | `cognito-user-pool` | AWS | `cognito-idp:DescribeUserPool` | Exists by name, pool ID | 📋 |
| 8 | `cognito-app-client` | AWS | `cognito-idp:DescribeUserPoolClient` | Exists, registered callback URLs | 📋 |
| 9 | `google-oauth-client` | Google | Local credentials file read | Registered redirect URIs (no live API — see Part 3) | 📋 |
| 10 | `atlas-cluster` | MongoDB Atlas | Atlas Admin API, read-only key | Exists, state, connection string | 📋 |
| 11 | `iam-role` | AWS | `iam:GetRole`, `iam:ListAttachedRolePolicies` | Attached policy ARNs carry correct region (catches silent wrong-region grants) | 📋 |
| 12 | `resend-domain` | Resend | Resend API, read-only key | Domain exists, status == `verified` | 📋 |
| 13 | `application` | Local | Reads `.env` / `.env.example` | Declared env vars the app expects | 📋 |
| 14 | `env-file` | AWS (via SSM) | `ssm:SendCommand` (read-only script) | Keys present on box, file mode is `600` | 📋 |
| 15 | `systemd-unit` | AWS (via SSM) | `ssm:SendCommand` (read-only script) | Unit loaded/active, service status | 📋 |

---

## Part 2 — Edge Contracts

*What two independently-managed resources owe each other. This is where the actual product lives.*

### `dns-validation` — ACM ↔ Cloudflare
**Status: ✅ Proven** (this is `ACM_DNS_VALIDATION`, live-tested on `anomica.ai`; also live PASS on subdomain `staging.anomica.ai` in a second region us-east-2 with zone auto-resolution)
- **Providers:** AWS (acm-cert) → Cloudflare
- **Read order:** AWS first — Cloudflare's target record name comes from AWS's expected value; if AWS is unreadable, contract is UNKNOWN, not guessed.
- **Verifies:** The DNS validation CNAME ACM expects exists in Cloudflare, unproxied, with the correct target value.
- **Failure modes:** `missing` (no record found) · `proxied` (record exists, proxy enabled — blocks ACM's crawler) · `mismatch` (record exists, unproxied, wrong value)

### `sni-attachment` — ACM ↔ ALB
**Status: ✅ Proven** — implemented, unit-tested (all four states), live-tested against `crosswire-alb` (us-east-2): real PASS (cert on the HTTPS listener, `default=true`) and real FAIL (`listener-missing`, before the HTTPS listener existed). `not-attached` is effectively unreachable (AWS requires a cert on an HTTPS listener) and `wrong-cert-serving` needs a second in-region cert — both stay unit-tested.
- **Providers:** AWS only (acm-cert, alb)
- **Verifies:** The certificate's ARN is actually present in the ALB's HTTPS listener certificate list — a cert can be perfectly valid and issued while not being the one actually serving traffic.
- **Failure modes** *(proposed)*: `not-attached` (cert ISSUED, ARN absent from listener) · `listener-missing` (no HTTPS listener exists at all) · `wrong-cert-serving` (a different, valid cert is attached instead)

### `routes-to` — ALB ↔ Target Group
**Status: ✅ Proven** — implemented (`ALB_ROUTES_TO_TG`), unit-tested, and live-tested against real AWS (`crosswire-alb` → `crosswire-tg`): real PASS and real FAIL (`wrong-target-group`, asserting `anomica-tg`). `unhealthy-targets` split out as its own future contract per the mode-vs-contract heuristic (distinct read: DescribeTargetHealth).
- **Providers:** AWS only (alb, target-group)
- **Verifies:** The ALB's listener rule actually forwards to the intended target group.
- **Failure modes** *(proposed)*: `no-rule-match` (no listener rule routes to this TG) · `wrong-target-group` (rule exists, points elsewhere) · `unhealthy-targets` (routes correctly, but 0 healthy registered targets — arguably its own contract, flagged for a naming decision)

### `network-access` — EC2 ↔ Atlas
**Status: 📋 Specified — the original example this whole thesis started from**
- **Providers:** AWS (ec2) → MongoDB Atlas
- **Read order:** AWS first — need the instance's current public IP before checking Atlas's allowlist.
- **Verifies:** The EC2 instance's public IP is present in Atlas's project IP allowlist.
- **Failure modes** *(proposed)*: `not-allowlisted` (IP absent entirely) · `stale-entry` (allowlist has an old IP for this instance — e.g. after a stop/start cycle reassigned the public IP) · `allowlist-unreadable` (Atlas API key lacks scope — UNKNOWN, not FAIL)

### `dns-cname` — Cloudflare ↔ app config
**Status: ✅ Proven** — implemented (`DNS_CNAME`), live-tested against real Cloudflare (`anomica.ai`): real PASS, real FAIL (`wrong-target`), real FAIL (`proxy-mismatch`). Intended target/proxy are asserted inline per-invocation (a CLI/CI assertion), so it needs no maintained desired-state file / IaC.
- **Providers:** Cloudflare only
- **Verifies:** A record exists, points to the right target, and its proxy status matches an intended `mustBeProxied` flag (general-purpose version of the DNS-checking logic `dns-validation` uses for one specific case).
- **Failure modes** *(proposed)*: `missing` · `wrong-target` · `proxy-mismatch` (proxied when it shouldn't be, or vice versa)

### `has-instance-profile` — EC2 ↔ IAM
**Status: ✅ Proven** — implemented (`EC2_INSTANCE_PROFILE`), unit-tested, and live-tested against real running EC2 instances (us-east-2) across all three modes: real PASS (`molitor-test` with its attached profile), real `wrong-profile-attached`, and real `none-attached` (`crosswire-server`, no profile).
- **Providers:** AWS only (ec2, instance-profile)
- **Verifies:** The EC2 instance's actual attached IAM instance profile matches the intended one.
- **Failure modes** *(proposed)*: `none-attached` · `wrong-profile-attached`

### `assumes-role` — GitHub OIDC ↔ IAM
**Status: ✅ Proven** — implemented (`GITHUB_OIDC_ASSUMES_ROLE`), unit-tested, and live-tested against real AWS across all four modes: real PASS (`crosswire-gha-test` role trusting `repo:anomica/crosswire:ref:refs/heads/main`), real `wrong-branch-scope`, real `trust-policy-missing-repo`, and real `provider-not-configured` (a real role without OIDC). The "GitHub side" is the repo/branch you name, not a live GitHub read.
- **Providers:** GitHub → AWS (iam-role)
- **Verifies:** The IAM role's trust policy actually covers the right repo/branch `sub` claim for GitHub's OIDC provider — a common, silent CI/CD failure mode.
- **Failure modes** *(proposed)*: `trust-policy-missing-repo` · `wrong-branch-scope` (trust policy covers the repo but a different branch than the one actually deploying) · `provider-not-configured`

### `callback-registered` — Cognito ↔ Google OAuth
**Status: ✅ Proven, shipped as `CALLBACK_REGISTERED`** — live PASS against pool `us-east-2_3lKangE0a`; FAIL (`not-registered`) proven at the reader level against a broken redirect_uri and unit-tested.

The chain is Google → Cognito's hosted domain → app, so this checks that Cognito's `…/oauth2/idpresponse` URL is a registered redirect URI on the pool's Google client — NOT the App Client's callback URLs.

Two evolutions got us here:
1. **File-read (abandoned):** Google's downloaded `client_secret.json` doesn't contain `redirect_uris` for web clients, and there's no API to read them. Comparing against a hand-maintained file would mean checking against our own memory of Google's state — the exact untrusted-claim failure the tool exists to prevent. Dropped.
2. **Live probe (shipped):** Google's `/oauth2/authorize` endpoint *validates* a redirect_uri anonymously, before any login — serving the real sign-in page if it's registered, or a `redirect_uri_mismatch` error page if not. The reader replays exactly the anonymous request Cognito's "Sign in with Google" makes and classifies the response (markers derived empirically from recorded real responses: `signin/identifier` → registered, `signin/oauth/error` / `redirect_uri_mismatch` → not).

- **Providers:** AWS (Cognito: pool domain + Google IdP client_id) → Google (live authorize-endpoint probe).
- **Failure mode:** `not-registered`. UNKNOWN (never PASS) for: `pool-domain-unreadable`, `no-google-idp`, `probe-inconclusive` (Google returned neither known pattern — format drift), `request-failed` (network).
- **⚠️ Known fragility (the only contract with this property):** every verify makes a live, unauthenticated network request to Google, and parses a **webpage, not a versioned API** — its correctness depends on Google's response format staying stable (degrades to `probe-inconclusive`, never a false verdict, if it changes). Repeated calls under future always-on monitoring could also trip Google's bot detection. Fine on-demand; revisit before continuous monitoring. Still fully read-only: nothing is created, modified, or authenticated on either side.

### `hosts` — EC2 ↔ systemd/env (composite)
**Status: 📋 Specified**
- **Providers:** AWS via SSM (ec2, systemd-unit, env-file)
- **Verifies:** Systemd unit is running on the box, required env vars are present, SSM itself is reachable. Noted as "pre-edge + pass3" — likely a composite/ordering contract rather than a single atomic check; worth deciding whether this stays one contract or splits into `runs-env` + a systemd-state check to keep failure messages distinct per the established discipline.

### `runs-env` — Application ↔ env-file
**Status: 📋 Specified**
- **Providers:** Local (application) → AWS via SSM (env-file)
- **Verifies:** Every env var the app declares as required actually exists in the env file on the box.
- **Failure modes** *(proposed)*: `missing-key` (declared, absent on box) · `unreadable-file` (permissions/SSM failure — UNKNOWN)

### `ssm-env` — App expectations ↔ Parameter Store
**Status: ✅ Proven** — implemented (`SSM_PARAMETER`), unit-tested, and live-tested against real SSM across all three modes: real PASS and real `value-mismatch` (against a throwaway parameter, created and deleted), plus real `missing-parameter`. Intended value asserted inline; **values are redacted in output** (params may be secrets — reports match/lengths only, verified live). Also built: `SECURITY_GROUP_PORTS` (node reader #3) — ✅ live-proven against a real SG (PASS, `unexpected-port`, `missing-port`), inline-asserted port list.
- **Providers:** AWS (SSM Parameter Store)
- **Verifies:** Values actually in Parameter Store match what the app expects to find there.
- **Failure modes** *(proposed)*: `missing-parameter` · `value-mismatch`

---

## Part 3 — Deliberately Not Covered

| Item | Reason |
|---|---|
| `sends-email` / Brevo sender verification | Phase 4b stub — scoped but not started |
| `bucket-access` (S3 IAM policy check) | Not yet a reader; policy-simulation logic needed, nontrivial |
| Google consent screen status | No API exists for this — permanently manual, cannot be automated |

---

## Part 4 — Suggested Build Order

1. **`sni-attachment`** — smallest possible next step; extends proven ACM reader, new failure category (attachment, not agreement) rather than new provider.
2. **`callback-registered`** — second full cross-vendor contract (Google), most narratively complete alongside `dns-validation` for a demo or pitch.
3. **`network-access`** — the original motivating example; only new provider integration is Atlas's read-only API.
4. **`assumes-role`** — first GitHub-involving contract; unlocks CI/CD-adjacent pitch angle (OIDC trust misconfig).
5. Remaining node readers, built on demand as each gets pulled in by whichever edge contract needs it next — no reader should be built ahead of a contract that actually requires it.

Each, in order, gets the same treatment `dns-validation` got: real reader against real infrastructure, a deliberately-seeded real failure, a real fix, and — before moving to the next — a false-positive check against something already known to be fine.
