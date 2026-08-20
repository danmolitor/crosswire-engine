# Crosswire (engine)

Infrastructure verification — MVP.

Crosswire goes and *looks* at two independent providers and checks whether they
actually agree with each other, instead of trusting that each console looks
fine on its own. This repo is the backend core: a Go module with no UI.

Crosswire checks **9 contracts** across AWS, Cloudflare, and Google (see the
table below). The flagship is **ACM_DNS_VALIDATION**: an AWS ACM certificate
stuck in `PENDING_VALIDATION` while its validation CNAME sits in Cloudflare
*proxied* (orange cloud) will never validate — Cloudflare answers the DNS query
with its own edge IPs, so ACM's crawler never sees the token. Both consoles look
healthy. Crosswire catches it.

## Architecture

One function does the real work:

```go
engine.Verify(target engine.Target) (engine.Report, error)
```

Everything else is a thin shell over it — the CLI, the MCP tool, and any future
CI action or dashboard all call `Verify` and nothing else. The logic is never
duplicated.

```
engine/
  verify.go                    Verify(Target) — the single entrypoint: select applicable contracts,
                               read each needed provider once, evaluate, fold status
  registry.go                  Contract interface + the registered contract set
  target.go                    Target — what a run is pointed at (domain, alb, …)
  providers.go                 shared, memoized, read-only provider handles (AWS, Cloudflare)
  acm.go                       ReadACM()   AWS reader (read-only: acm:DescribeCertificate, acm:ListCertificates)
  alb.go                       ReadALB()   AWS reader (read-only: elasticloadbalancing:Describe*)
  cloudflare.go                ReadCloudflare() Cloudflare reader (read-only: zone:read, dns:read)
  contract.go                  ACMDNSValidationContract(aws, cf) — pure comparison
  contract_dnsvalidation.go    ACM_DNS_VALIDATION contract (AWS ↔ Cloudflare)
  contract_sniattachment.go    ACM_SNI_ATTACHMENT contract (ACM ↔ ALB, AWS-only)
  types.go                     Status, FailureMode, AWSState, CFState, ALBState, Result, ContractResult, ProviderRead, Report
cmd/crosswire/       CLI:  crosswire verify --domain example.com [--alb my-alb]
cmd/crosswire-mcp/   MCP stdio server, one tool: crosswire_verify (params: domain, optional alb)
cmd/demo/            demo harness (the only writer; separate write-scoped token)
```

## Contracts

| Name | Providers | Target keys | Verifies | Failure modes |
|------|-----------|-------------|----------|---------------|
| `ACM_DNS_VALIDATION` | AWS → Cloudflare | `domain` | validation CNAME exists in Cloudflare, unproxied, correct value | `missing` · `proxied` · `mismatch` |
| `ACM_SNI_ATTACHMENT` | AWS | `domain` + `alb` | the cert's ARN is actually on an ALB's HTTPS listener (issued ≠ serving) | `listener-missing` · `not-attached` · `wrong-cert-serving` |
| `EC2_INSTANCE_PROFILE` | AWS | `ec2` + `instance-profile` | the instance has the intended IAM instance profile attached | `none-attached` · `wrong-profile-attached` |
| `ALB_ROUTES_TO_TG` | AWS | `alb` + `target-group` | the ALB actually forwards to the intended target group | `no-rule-match` · `wrong-target-group` |
| `GITHUB_OIDC_ASSUMES_ROLE` | AWS | `iam-role` + `github-repo` (+ `github-branch`) | the role's trust policy lets this repo/branch assume it via GitHub OIDC | `provider-not-configured` · `trust-policy-missing-repo` · `wrong-branch-scope` |
| `DNS_CNAME` | Cloudflare | `cf-record` + `cf-expect-target` (+ `cf-expect-proxied`) | a CNAME exists, points to the asserted target, with the asserted proxy status | `missing` · `wrong-target` · `proxy-mismatch` |
| `SECURITY_GROUP_PORTS` | AWS | `security-group` + `expect-ports` | open inbound ports match the asserted list (catches exposure drift) | `unexpected-port` · `missing-port` |
| `SSM_PARAMETER` | AWS | `ssm-param` + `expect-value` | a Parameter Store value matches the asserted one (values redacted in output) | `missing-parameter` · `value-mismatch` |
| `CALLBACK_REGISTERED` | AWS + Google | `cognito-pool` | Cognito's `/oauth2/idpresponse` URL is a registered redirect URI on the pool's Google client — checked by a **live unauthenticated probe** of Google's authorize endpoint (Google has no read API) | `not-registered` |

`DNS_CNAME`, `SECURITY_GROUP_PORTS`, and `SSM_PARAMETER` take their intended
state as **inline assertions** (per-invocation flags), not a maintained
desired-state file — the caller asserts a fact they already know, the same way a
test assertion does.

A run evaluates every registered contract that `AppliesTo` the target — pass the
keys for the contracts you want. Providers each contract needs are read **once**
and shared across contracts (e.g. one ACM read serves both ACM contracts).

Nothing in this module writes to any provider. No credential it uses has
modify permissions.

## Build

```bash
go mod tidy && go build ./...
go build -o bin/crosswire     ./cmd/crosswire
go build -o bin/crosswire-mcp ./cmd/crosswire-mcp
```

## Run

```bash
export CLOUDFLARE_API_TOKEN=...        # read-only: zone:read + dns:read
export AWS_PROFILE=your-profile        # or use your default ~/.aws
export AWS_REGION=us-east-1            # region the cert lives in (default us-east-1)
# optional: pin the zone instead of auto-resolving it
# export CROSSWIRE_CF_ZONE=example.com

crosswire verify --domain example.com
```

Exit codes compose with CI: `0` PASS, `1` FAIL, `2` UNKNOWN (nothing failed but
something couldn't be verified — an unreadable provider is never coerced to a
pass). `1` vs `2` lets a pipeline tell a real break from a blind spot.

Example failing output:

```
✗ Verification failed

Domain:  example.com
Checked: 2026-08-17T14:02:11Z

Contract: ACM_DNS_VALIDATION — FAIL (mismatch)
Expected: _abc123.example.com → _xyz.acm-validations.aws
Observed: _abc123.example.com → _xyz.acm-validations.aws-broken
AWS ACM status: PENDING_VALIDATION

Providers:
  aws         readable    status=PENDING_VALIDATION arn=arn:aws:acm:...
  cloudflare  readable    content=_xyz.acm-validations.aws-broken proxied=false
```

## Verdict model

`engine.Verify` returns a `Report` with a three-valued `overall_status` and a
per-contract `results` list (not just the worst outcome):

- **PASS** — every contract's providers were readable and every contract agreed.
- **FAIL** — a contract's providers were readable and it disagreed; the result
  carries a structured `failure_mode` (`missing` / `proxied` / `mismatch`) plus
  `expected` / `observed`.
- **UNKNOWN** — a provider was unreadable, or a precondition wasn't met (no cert,
  no validation record); the result carries a `reason`. Never coerced to PASS.

Each provider is read once and shared across contracts; every provider's
read-state is recorded in `providers` so a blind spot is visible, not silent.

## MCP

`crosswire-mcp` is a stdio MCP server exposing one tool, `crosswire_verify`,
with one parameter, `domain`. It calls the same `engine.Verify` and returns the
same `Report` as JSON. `isError` is set only on overall FAIL; the JSON's
`overall_status` carries PASS/FAIL/UNKNOWN. It exists so an agent can call the
verifier.

## Credentials & scopes

| Provider   | How it's read                          | Permissions needed                          |
|------------|----------------------------------------|---------------------------------------------|
| AWS        | default credential chain (`~/.aws`)    | `acm:DescribeCertificate`, `acm:ListCertificates` — read-only |
| Cloudflare | `CLOUDFLARE_API_TOKEN` env var         | `zone:read`, `dns:read` — read-only         |

## Demo harness (`cmd/demo`)

`cmd/demo` stages the "agent lies, Crosswire catches it" scenario for the demo
video. It deliberately points the ACM validation CNAME at a wrong value, prints
a fake agent transcript claiming success, then runs the real `engine.Verify` —
which catches the lie. (It breaks via a value mismatch rather than proxying,
because Cloudflare rejects `proxied:true` on any `*.acm-validations.aws`
target.)

This is the **only** code in the repo that writes to a provider, and it uses a
**separate, write-scoped** Cloudflare token so the engine's credential paths
stay read-only:

```bash
export CLOUDFLARE_API_TOKEN=...        # engine, read-only: zone:read + dns:read
export CROSSWIRE_DEMO_CF_TOKEN=...     # demo setup ONLY, write: dns:edit on the zone
export AWS_PROFILE=your-profile
export AWS_REGION=us-east-1

go run ./cmd/demo --domain test.yourdomain.com    # break + verify (catches it)
go run ./cmd/demo --domain test.yourdomain.com --reset   # repair the record
```

Precondition: the ACM validation CNAME must already exist in the zone
(unproxied, correct value). The break step overwrites its value with a wrong
one; `--reset` restores the ACM-expected value. The demo never creates, deletes,
or proxies records. It is not wired through the MCP tool — that's the next step.
