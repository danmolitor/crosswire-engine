# Crosswire

**Integration tests for your infrastructure.**

## Mission

Crosswire independently discovers and verifies the contracts that hold a software system together.

Modern infrastructure consists of independently configured services, resources and providers. Each understands its own configuration, but no individual system necessarily understands whether its relationships with other systems are correct.

Crosswire verifies those relationships against live evidence.

## Core question

**Which contracts exist in my stack, and what is their current status?**

Every supported contract should produce an actionable, evidence-backed verdict:

- **PASS:** Available evidence establishes that the defined obligation is satisfied.
- **FAIL:** Available evidence establishes a violation.
- **UNKNOWN:** Insufficient evidence exists to reach a reliable conclusion.

## Positioning

Infrastructure-as-code tools primarily establish whether deployed resources conform to declared configuration. Monitoring tools observe availability and runtime behavior.

Crosswire specializes in independently verifying whether infrastructure components agree with one another, regardless of whether they were configured through Terraform, vendor dashboards, deployment pipelines or AI agents.

Crosswire complements these tools rather than replacing them.

## Engineering principles

- **Read-only:** Never modify the infrastructure being verified.
- **Local-first:** Execute within the user's environment without requiring a hosted control plane.
- **Private:** No telemetry by default, no centralized credential storage and automatic redaction of sensitive values.
- **Least privilege:** Document the minimum permissions required by each contract.
- **Independent:** Obtain evidence directly from authoritative systems rather than trusting deployment claims.
- **Deterministic:** Evaluate contracts using explicit, testable logic.
- **Epistemically honest:** Never mistake missing evidence for correctness.
- **Relationship-first:** Prioritize obligations between independently configured components, particularly across provider boundaries.
- **Minimal configuration:** Derive expectations from authoritative provider information wherever possible.
- **Evidence-backed:** Explain verdicts with observations, provenance and machine-readable failure modes.
- **Composable:** Maintain reusable provider observations and verification primitives.
- **Explicit coverage:** Never imply that an entire system is correct merely because its supported contracts pass.

## Contract classification

### Relational contracts

The primary focus of Crosswire. Verify agreement between independently configured components.

Examples:

- AWS ACM ↔ Cloudflare DNS
- AWS EC2 ↔ MongoDB Atlas
- GitHub Actions ↔ AWS IAM
- Resend ↔ DNS
- Vercel ↔ Cloudflare
- AWS Cognito ↔ Google OAuth

### Behavioral contracts

Establish properties through carefully scoped, non-mutating external probes when authoritative configuration cannot be directly inspected.

Examples:

- OAuth redirect acceptance
- TLS certificate presentation
- Public DNS resolution
- Endpoint reachability

### Assertion contracts

Verify explicit expectations supplied by a caller or trusted specification.

These are useful supporting capabilities, but should not dominate the contract library or be presented as independent proof of user intent.

## Architecture

Maintain a standalone Go verification engine with thin interfaces for CLI, MCP and CI/CD integrations.

Separate the following responsibilities:

1. **Provider adapters:** Obtain authoritative observations.
2. **Resource identity:** Address resources across accounts, regions, environments and providers.
3. **Contract registry:** Define supported obligations and required evidence.
4. **Verification engine:** Deterministically evaluate explicit contract instances.
5. **Evidence model:** Represent observations, verdicts, uncertainty and failure reasons.
6. **Discovery engine:** Identify candidate relationships and instantiate applicable contracts.
7. **Distribution interfaces:** CLI, MCP and GitHub Action.

Discovery and verification must remain independent. Heuristic discovery may propose a relationship, but must never determine its verification verdict.

## Reference stacks

Expand coverage vertically through coherent, commonly deployed stacks rather than accumulating disconnected provider integrations.

### Stack A: Traditional cloud infrastructure

- AWS
- Cloudflare
- GitHub
- MongoDB Atlas
- Google OAuth
- Resend or SES

Focus on networking, deployment identity, certificates, routing, authentication, database access and email configuration.

### Stack B: Modern SaaS infrastructure

- Vercel or Railway
- Cloudflare
- GitHub
- Supabase or Neon
- Resend
- Stripe
- Clerk or Supabase Auth

Focus on custom domains, deployment bindings, database configuration, authentication, email delivery and webhooks.

These stacks are initial coverage targets, not rigid requirements.

## Contract acceptance criteria

Every new relational contract should establish:

- What obligation exists.
- Why the obligation matters.
- Which system provides the authoritative expectation.
- Which observations are required.
- What constitutes PASS, FAIL and UNKNOWN.
- Which failure modes are detectable.
- Which conditions remain outside its verification scope.
- Which credentials and permissions are necessary.
- How sensitive evidence is protected.

Every contract should include deterministic unit tests and documented live validation wherever practical.

## Execution roadmap

### Phase 1: Strengthen the foundation

- Correct certificate renewal verification semantics.
- Address resource lookup ambiguity and pagination.
- Correct configuration precedence.
- Replace ambient global configuration with explicit per-run configuration.
- Support multiple resource instances, environments and regions.
- Introduce extensible provider registration.
- Strengthen CLI and MCP test coverage.
- Preserve the existing read-only boundary.

### Phase 2: Distribution and validation

- Bring the MCP server into parity with the verification engine.
- Expose supported contracts and their required inputs.
- Demonstrate independent verification in a real AI agent deployment workflow.
- Publish a GitHub Action for post-deployment verification.
- Collect feedback from outside users and document real failures detected.

### Phase 3: Contract coverage

- Prioritize the highest-value relationships in Stack A.
- Upgrade existing inline assertions into relational contracts where appropriate.
- Expand into Stack B.
- Extract reusable verification primitives as recurring patterns emerge.
- Target approximately 30 high-value contract types across coherent reference stacks.

### Phase 4: Automatic discovery

- Discover resources through provider APIs and repository inspection.
- Infer candidate relationships from authoritative configuration.
- Instantiate applicable contracts automatically.
- Distinguish confirmed relationships from inferred candidates.
- Report verified relationships alongside coverage gaps.

### Phase 5: Continuous assurance

Explore these capabilities only after establishing meaningful adoption:

- Scheduled verification.
- Historical evidence and contract status.
- Change-triggered verification.
- Dependency and impact analysis.
- Organization-wide reporting.
- Contract composition and system-level reasoning.

## Commercial hypothesis

As infrastructure becomes more heterogeneous and AI agents perform more deployment and configuration work, independent verification becomes increasingly valuable.

Crosswire could become the verification layer used by engineers, autonomous agents, deployment pipelines, platform engineering teams and managed service providers.

Potential commercial offerings include continuous verification, centralized evidence, organizational reporting and deployment assurance.

Commercial demand remains unvalidated. Prioritize correctness, useful coverage and real-world adoption before building a hosted platform.

## Success metrics

Measure progress by:

- Real infrastructure failures detected.
- Previously unknown problems discovered.
- Useful contract coverage per reference stack.
- Time required to configure and run verification.
- False-positive and false-negative rates.
- Recurring usage in deployment and agent workflows.

Provider count, contract count and GitHub stars are secondary indicators.

## Long-term vision

Crosswire becomes a standard library and execution engine for infrastructure contracts.

Engineers and AI agents can independently establish what is working, what is broken, what remains unknown and which relationships require attention across an entire technology stack.
