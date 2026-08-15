# Crosswire (engine)

Infrastructure verification — MVP.

Crosswire goes and *looks* at two independent providers and checks whether they
actually agree with each other, instead of trusting that each console looks
fine on its own. This repo is the backend core: a Go module with no UI.

The MVP checks one contract: **ACM_DNS_VALIDATION**. An AWS ACM certificate
stuck in `PENDING_VALIDATION` while its validation CNAME sits in Cloudflare
*proxied* (orange cloud) will never validate — Cloudflare answers the DNS query
with its own edge IPs, so ACM's crawler never sees the token. Both consoles look
healthy. Crosswire catches it.

## Architecture

One function does the real work:

```go
engine.Verify(domain string) (engine.Report, error)
```

Everything else is a thin shell over it — the CLI, the MCP tool, and any future
CI action or dashboard all call `Verify` and nothing else. The logic is never
duplicated.

```
engine/
  verify.go      Verify() — the single entrypoint
  acm.go         ReadACM()        AWS reader   (read-only: acm:DescribeCertificate, acm:ListCertificates)
  cloudflare.go  ReadCloudflare() Cloudflare reader (read-only: zone:read, dns:read)
  contract.go    ACMDNSValidationContract(aws, cf) Result
  types.go       AWSState, CFState, Result, Report
cmd/crosswire/       CLI:  crosswire verify --domain example.com
cmd/crosswire-mcp/   MCP stdio server, one tool: crosswire_verify
```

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

Exit code is 0 on pass, 1 on fail — so it composes with CI.

Example failing output:

```
✗ Verification failed

Contract: ACM_DNS_VALIDATION
Expected: _abc123.example.com → _xyz.acm-validations.aws (direct, unproxied)
Observed: Cloudflare proxy = enabled on this record
AWS ACM status: PENDING_VALIDATION
```

## MCP

`crosswire-mcp` is a stdio MCP server exposing one tool, `crosswire_verify`,
with one parameter, `domain`. It calls the same `engine.Verify` and returns the
same `Report` as JSON. It exists so an agent can call the verifier.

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
