# Real-World Failures Motivating Crosswire Contracts

Every relational contract in Crosswire should trace back to a real failure where
independently managed systems appeared healthy on their own while the
relationship between them was broken. This log keeps contract expansion grounded
in real engineering incidents rather than speculative checks.

---

## Implemented & Active Contracts

### 1. ACM ↔ Cloudflare DNS Validation, Renewal & CAA (`ACM_DNS_VALIDATION`)
* **DNS cleanup breaks silent auto-renewal** — [Perun Engineering: Five AWS Certificate Manager failure patterns](https://perun.au/insights/aws-certificate-manager-production)
  * Engineers remove ACM validation CNAMEs during DNS cleanup without realizing ACM relies on those records for automatic renewal. The cert stays `ISSUED` until renewal silently fails months later.
  * **Detected by:** `ACM_DNS_VALIDATION` (`missing` / `proxied` / `mismatch` evaluated on `ISSUED` certs as well as `PENDING_VALIDATION`, with `impact: renewal-at-risk`).
* **Production API outage from unnoticed renewal failure** — [IPinfo: Post-Mortem — September 17th API Outage](https://ipinfo.io/blog/post-mortem-september-17th-api-outage)
  * A DNS challenge renewal failure went unnoticed across 45 days of retry attempts before expiring and taking down the production API for ~2.5 hours.
  * **Detected by:** `ACM_DNS_VALIDATION` run continuously (e.g. daily scheduled GitHub Action).
* **Hidden CAA restriction blocking ACM** — [r/aws discussion: ACM + Cloudflare hidden CAA issue](https://www.reddit.com/r/aws/comments/1jwitlq)
  * Validation CNAME was exact and unproxied, yet ACM stayed stuck because a CAA record on the domain/apex excluded Amazon CAs.
  * **Detected by:** `ACM_DNS_VALIDATION` (`caa-blocked` — walks RFC 8659 labels up to zone apex checking `issue` / `issuewild` against `amazon.com`, `amazonaws.com`, `amazontrust.com`, `awstrust.com`).
* **Orange-cloud proxying hides ACM validation token** — `terravue` production scar tissue
  * Cloudflare proxies the CNAME and answers with edge IPs instead of the ACM token; both consoles look healthy.
  * **Detected by:** `ACM_DNS_VALIDATION` (`proxied`).

### 2. GitHub Actions Workflow ↔ AWS IAM OIDC Trust (`GITHUB_OIDC_ASSUMES_ROLE`)
* **Subject (`sub`) claim mismatch between workflow and trust policy** — [Troubleshooting GitHub Actions to AWS OIDC Authentication](https://dev.to/stoicdavi/troubleshooting-github-actions-to-aws-oidc-authentication-1a7n) · [GitHub Actions OIDC AccessDenied May Be a Trust-Policy Problem](https://dev.to/psbrau-tech/github-actions-oidc-accessdenied-may-be-a-trust-policy-problem-not-a-permission-policy-problem-55fc)
  * IAM provider, role, and workflow all appear valid in isolation, but GitHub emits a `sub` claim (especially `repo:<org/repo>:environment:<env>` when a job declares `environment:`, replacing the branch ref!) that AWS's trust policy rejects with a confusing `AccessDenied`.
  * **Detected by:** `GITHUB_OIDC_ASSUMES_ROLE` with `github-workflow` (`missing-id-token-permission`, `workflow-role-mismatch`, `provider-not-configured`, `trust-policy-missing-repo`, `wrong-branch-scope`, `wrong-subject-scope`).

### 3. AWS Cognito ↔ Google OAuth Redirect Registration (`CALLBACK_REGISTERED`)
* **Silent `redirect_uri_mismatch` on hosted login** — `terravue` production scar tissue
  * Cognito's Google IdP configuration looks green, Google's OAuth client exists, and Google provides no read API for registered redirect URIs — login fails only when a real user clicks "Sign in with Google."
  * **Detected by:** `CALLBACK_REGISTERED` (`not-registered`, verified via live unauthenticated authorize-endpoint probe).

### 4. AWS ACM ↔ ALB Listener Attachment (`ACM_SNI_ATTACHMENT`) & ALB ↔ Target Group (`ALB_ROUTES_TO_TG`)
* **Issued certificate not serving / listener routing elsewhere** — `terravue` production scar tissue
  * A cert is `ISSUED` in ACM while the ALB's HTTPS listener serves a different cert (or no HTTPS listener exists); or an ALB's listener rules forward to a different target group than expected.
  * **Detected by:** `ACM_SNI_ATTACHMENT` (`listener-missing`, `not-attached`, `wrong-cert-serving`) and `ALB_ROUTES_TO_TG` (`no-rule-match`, `wrong-target-group`).

### 5. Live TLS Certificate Chain & Expiry (`TLS_LIVE_PRESENTATION`)
* **Expired certificates & broken intermediate chains** — [IPinfo: Post-Mortem — September 17th API Outage](https://ipinfo.io/blog/post-mortem-september-17th-api-outage) · [Shopify: That Old Certificate Expired and Started an Outage](https://shopify.engineering/that-old-certificate-expired-and-started-an-outage-this-is-what-happened-next)
  * Live HTTPS endpoints serving expired, soon-to-expire, mismatched, or untrusted certificate chains.
  * **Detected by:** `TLS_LIVE_PRESENTATION` (`handshake-failed`, `cert-expired`, `cert-expiring-soon`, `hostname-mismatch`, `untrusted-chain` evaluated on the successfully validated x509 chain; inconclusive network errors map to `UNKNOWN`).

### 6. Cloudflare CNAME ↔ AWS ALB Origin (`CLOUDFLARE_ALB_ORIGIN`)
* **Stale DNS CNAME after ALB replacement or inactive ALB** — `terravue` production scar tissue
  * A Cloudflare CNAME continues pointing to an old ALB hostname after replacement or points at an inactive load balancer.
  * **Detected by:** `CLOUDFLARE_ALB_ORIGIN` (`missing`, `wrong-origin`, `alb-not-active`; an ALB absent from the scanned account/region yields `UNKNOWN` rather than assuming a dangling origin).

### 7. DNS Delegation & Email Auth Coherence (`DNS_DELEGATION_HEALTH`, `EMAIL_AUTH_DNS`)
* **Authoritative nameserver delegation & email authentication breakage** — [Clerk: DNS Provider Outage Postmortem](https://clerk.com/blog/2026-02-10-dns-outage-postmortem)
  * Public NS delegation diverging from Cloudflare's assigned nameservers, inactive zones, or broken SPF/DMARC records (duplicate `v=spf1` causing RFC 7208 PermError, missing DMARC, permissive `+all`, invalid `p=` policy).
  * **Detected by:** `DNS_DELEGATION_HEALTH` (`missing-ns`, `ns-mismatch`, `zone-not-active`) and `EMAIL_AUTH_DNS` (`duplicate-spf`, `duplicate-dmarc`, `permissive-spf`, `missing-spf`, `missing-dmarc`, `invalid-dmarc`).

### 8. SaaS Seam Contracts (`RESEND_DNS_VERIFICATION`, `STRIPE_WEBHOOK_REACHABILITY`, `VERCEL_CLOUDFLARE_DNS`, `RAILWAY_CLOUDFLARE_DNS`)
* **Stripe webhook disabling & TLS/origin outages** — [Stripe: Webhooks — Connection to remote host denied](https://support.stripe.com/questions/webhooks-how-to-investigate-and-fix-connection-to-remote-host-denied)
  * Disabled endpoints, insecure URLs, expired/untrusted TLS chains, HTTP 5xx origin/gateway outages, or missing webhook routes (`HEAD 404` + `OPTIONS 404` → `webhook-route-not-found`; ambiguous `OPTIONS` without `Allow: POST` yields `UNKNOWN` rather than a false `PASS`) caught before Stripe permanently disables webhook delivery (`STRIPE_WEBHOOK_REACHABILITY`).
* **Email sending domain DNS drift** — Resend ↔ Cloudflare DKIM/SPF/MX record mismatches, proxied tracking CNAMEs, or unverified domain state (`RESEND_DNS_VERIFICATION`).
* **Custom domain DNS & Cloudflare proxy traps on PaaS hosts** — Vercel and Railway custom domains with missing/mismatched Cloudflare A/CNAME records or orange-cloud proxying blocking TLS verification (`VERCEL_CLOUDFLARE_DNS`, `RAILWAY_CLOUDFLARE_DNS`).

### 9. Level 3 Functional & Environment Alignment Contracts (`API_ENDPOINT_ALIGNMENT`, `FRONTEND_API_CORS`, `CLERK_ENVIRONMENT_ALIGNMENT`, `STRIPE_ENVIRONMENT_ALIGNMENT`, `EMAIL_SENDER_ALIGNMENT`, `ACM_LIVE_CERT_MATCH`)
* **Renewed certificate not loaded by serving edge** — [GoCardless: Service Outage Incident Review](https://gocardless.com/blog/incident-review-service-outage-on-25-october-2020)
  * Certificate manager holds a newly renewed certificate while live TLS:443 continues presenting an older pre-renewal certificate (`stale-cert-serving`) or an unrelated certificate (`live-cert-mismatch`). Compares AWS ACM's active serial number directly against the live x509 leaf (`ACM_LIVE_CERT_MATCH`).
* **Authentication & identity environment/tenant mismatch** — [Microsoft Research: How to Fight Production Incidents? (SoCC 2022)](https://www.microsoft.com/en-us/research/wp-content/uploads/2022/09/3542929.3563482.pdf) · [Harness: Deployment Authentication Mismatch](https://onlineornot.com/status/harness/incidents/OGrZnRG-OxkR)
  * Production running Clerk test/dev keys (`clerk-test-key-in-production`), staging running live keys (`clerk-live-key-in-nonprod`), frontend/backend Clerk mode or tenant disagreement (`clerk-mode-mismatch`, `clerk-instance-mismatch`), or broken Clerk Frontend API TLS / `/.well-known/jwks.json` (`clerk-jwks-unavailable`) (`CLERK_ENVIRONMENT_ALIGNMENT`).
* **Cross-environment misrouting & localhost leaks in production** — Frontend deployment pointing at loopback (`local-target-in-prod`), insecure `http://` (`insecure-api-url`), or a backend deployment in a different authoritative environment class (`cross-env-target`) verified via deployment identity rather than hostname guesses (`API_ENDPOINT_ALIGNMENT`).
* **Production browser CORS rejections** — Authoritatively derived from the deployed frontend's configured API URL and bound domain (never guessed from sibling subdomains), running a read-only HTTP `OPTIONS` preflight to catch missing/mismatched `Access-Control-Allow-Origin`, invalid wildcard+credentials combinations, or disallowed methods/headers (`FRONTEND_API_CORS`).
* **Stripe live/test environment mismatches** — Production running `pk_test_`/`sk_test_` (`test-key-in-production`), staging running live keys (`live-key-in-nonprod`), or frontend/backend mode disagreement (`stripe-mode-mismatch`), classified strictly in-memory at the provider boundary so raw secrets never leave the adapter (`STRIPE_ENVIRONMENT_ALIGNMENT`).
* **Unauthorized application email sender domains** — Deployed service `EMAIL_FROM`/`FROM_EMAIL`/`RESEND_FROM` pointing to a domain missing or unverified in Resend (`EMAIL_SENDER_ALIGNMENT`).

---

## Planned High-Signal Contracts (Phase 3 Queue)

| Incident / Source | Broken Seam | Planned Contract |
|---|---|---|
| `terravue` scar tissue / EC2 restart IP churn | AWS EC2 public IP ↔ MongoDB Atlas IP allowlist | `EC2_ATLAS_ALLOWLIST` |
| [Clerk: DNS Provider Outage Postmortem](https://clerk.com/blog/2026-02-10-dns-outage-postmortem) | AWS SES DKIM/SPF ↔ Cloudflare DNS | `SES_DNS_VERIFICATION` |
| [Slack: The Case of the Recursive Resolvers](https://slack.engineering/what-happened-during-slacks-dnssec-rollout/) | Registrar DS records ↔ authoritative DNSKEY / DNSSEC chain | `DNSSEC_CHAIN_CONSISTENCY` |
| `terravue` scar tissue / VPC ingress mismatches | ALB security group ↔ target EC2 security group on target group port | `ALB_EC2_SG_ACCESS` |
