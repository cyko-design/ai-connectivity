# AI Connectivity - Product Requirements Document

**Version:** 1.0  
**Date:** 4 December 2026  
**Status:** Draft - POC Development  
**Owner:** cyko-design  
**Repository:** https://github.com/cyko-design/ai-connectivity  
**Platform:** macOS - Intel and Apple Silicon  
**Product stage:** Experimental Proof of Concept

---

## 1. Executive Summary

AI Connectivity is a standalone macOS Proof of Concept (POC) investigating how desktop applications can connect to multiple AI providers through a common integration interface.

The POC evaluates both conventional API-key authentication and subscription-based authentication.

Its primary objective is to determine whether these connectivity methods are technically feasible, secure and permitted by their respective providers.

Successful findings may support reusable connectivity components for future desktop applications.

**The project is not production-ready. Live subscription authentication, subscription-funded inference and production credential isolation remain unverified.**

## 2. Problem Statement

Applications integrating multiple AI providers typically require separate authentication implementations, credential storage mechanisms, model discovery procedures and inference interfaces.

Subscription-based access introduces additional challenges:

- Subscription authentication may not be available to third-party applications.
- Successfully authenticating does not necessarily authorise inference.
- Providers impose different eligibility and usage restrictions.
- Native applications require secure credential and process isolation.
- Developers need reliable testing without exposing personal accounts or incurring inference charges.

AI Connectivity will evaluate these concerns within one standalone research application.

## 3. Goals

| ID | Goal | Priority |
|---|---|---|
| G-01 | Validate the four approved connectivity methods | Critical |
| G-02 | Establish provider-policy eligibility | Critical |
| G-03 | Provide a common provider integration interface | High |
| G-04 | Demonstrate secure native credential handling | Critical |
| G-05 | Verify authenticated model discovery and inference | Critical |
| G-06 | Support Intel and Apple Silicon macOS | High |
| G-07 | Support deterministic, credential-free testing | High |
| G-08 | Establish independently reusable integration boundaries | Medium |

### Success definition

The POC succeeds only when each method has an evidence-based feasibility verdict, supported by executable validation where permitted.

A method may receive a **NO-GO** verdict because of provider restrictions even when technically implementable.

POC success does not require every subscription method to become production-eligible.

## 4. Scope

### 4.1 In scope

- OpenAI API-key connectivity.
- ChatGPT subscription sign-in through the evaluated Sign in with ChatGPT (SIWC) mechanism.
- Anthropic API-key connectivity.
- Claude subscription OAuth through the Pi SDK integration.
- Native desktop authentication lifecycle.
- Credential isolation and secure storage.
- Provider and model selection.
- Model discovery.
- Controlled inference.
- Cancellation, timeouts and error handling.
- Synthetic and offline validation.
- macOS Intel and Apple Silicon compatibility.
- Provider-policy feasibility assessment.

### 4.2 Out of scope

- Production deployment.
- Trading, investment analysis or automated transactions.
- QuantCrew application code or business workflows.
- Commercial subscription redistribution.
- Unauthorised provider authentication or inference.
- General-purpose autonomous AI agents.
- Cloud-hosted authentication infrastructure.
- Additional providers before the four approved methods are evaluated.
- Commercially supported SDK distribution.

## 5. Approved Connectivity Methods

The following four methods are fixed within the current POC scope.

| ID | Provider | Authentication | Integration boundary |
|---|---|---|---|
| C-01 | OpenAI | API key | Native API-key provider adapter |
| C-02 | ChatGPT | Subscription sign-in (SIWC) | Native SIWC authentication and session lifecycle |
| C-03 | Anthropic | API key | Native API-key provider adapter |
| C-04 | Claude | Subscription OAuth | Pi SDK integration through an isolated native-controlled host |

### 5.1 Provider-policy requirements

- Each provider method must be assessed independently.
- An authenticated identity must not be treated as proof of inference entitlement.
- Subscription sign-in and API-key authentication must remain separate.
- Unsupported subscription integrations must not silently fall back to API-key billing.
- Provider permission must be established before enabling restricted live flows.
- No third-party OAuth integration may be represented as officially endorsed without evidence.

### 5.2 Claude integration constraint

The approved Claude subscription method uses the Pi SDK.

It must not be replaced with Claude CLI authentication or substituted with API-key authentication to satisfy the subscription feasibility criterion.

The existing SDK-based implementation must be preserved during subsequent development.

## 6. Functional Requirements

### 6.1 Provider management

| ID | Requirement | Acceptance criterion |
|---|---|---|
| FR-01 | List all four connectivity methods | All methods appear separately |
| FR-02 | Select a provider and authentication method | Selection determines the correct adapter |
| FR-03 | Expose connection status | Disconnected, authenticating, connected or error states are distinguishable |
| FR-04 | Prevent unintended method substitution | No automatic crossover between API-key and subscription access |
| FR-05 | Handle unavailable methods | Explain unsupported or blocked connectivity without claiming success |

### 6.2 Authentication and sessions

| ID | Requirement | Acceptance criterion |
|---|---|---|
| FR-06 | Support API-key authentication | Credential validity can be tested through authorised provider interfaces |
| FR-07 | Support the evaluated SIWC lifecycle | State, PKCE, redirect and token validation follow the approved native design |
| FR-08 | Support the evaluated Pi SDK OAuth lifecycle | SDK session handling operates through the isolated host |
| FR-09 | Support sign-out | Session state and applicable credentials are invalidated |
| FR-10 | Handle expiry and refresh | Expired credentials cannot be treated as valid |
| FR-11 | Handle failed authentication | No partial or misleading connected state persists |
| FR-12 | Support cancellation | Cancelled operations do not leave active unintended sessions |

### 6.3 Model discovery

| ID | Requirement | Acceptance criterion |
|---|---|---|
| FR-13 | Discover available models | Results are associated with the authenticated provider and account |
| FR-14 | Distinguish catalogue from entitlement | A listed model is not automatically considered accessible |
| FR-15 | Handle unavailable models | Appropriate failure state is returned |
| FR-16 | Prevent stale account data | Switching accounts invalidates outdated model availability |

### 6.4 Inference

| ID | Requirement | Acceptance criterion |
|---|---|---|
| FR-17 | Submit a controlled inference request | Request uses the explicitly selected provider, account and model |
| FR-18 | Return a response | Successful output can be attributed to the intended provider |
| FR-19 | Handle failure and timeout | Errors are sanitised and bounded |
| FR-20 | Support cancellation | Pending operations are invalidated and owned resources cleaned up |
| FR-21 | Prevent unintended spending | Live requests require explicit authorisation |
| FR-22 | Distinguish simulated from live responses | Synthetic output cannot be mistaken for actual inference |

### 6.5 User interface

The interface should provide:

- Provider and method selection.
- Authentication controls.
- Account and connection state.
- Available-model selection.
- A minimal inference test interface.
- Observable error and cancellation states.
- Clear experimental and synthetic-operation indicators.

**UI baseline:** Tauri application using shadcn/ui Neutral, dark mode.

Visual refinement and a broader design system are deferred.

## 7. Technical Architecture

### 7.1 Application foundation

- Tauri 2 desktop architecture.
- Rust native application layer.
- React and TypeScript frontend.
- macOS Universal 2 target for Intel and Apple Silicon.
- Native-controlled authentication and worker boundaries.

### 7.2 Provider abstraction

Provider integrations should expose conceptually consistent operations for:

- Authentication.
- Session state.
- Model catalogue and availability.
- Model selection.
- Inference.
- Cancellation.
- Sign-out.

Provider-specific behaviour must remain within its own adapter.

The interface must not conceal material differences in entitlement, costs or provider policies.

### 7.3 Native SIWC broker

The approved security design uses a dedicated native credential-owning broker.

Requirements:

- Credentials must remain outside the WebView.
- Native authentication must validate OAuth state and PKCE.
- Token validation must include issuer, audience, signature, expiry and applicable claims.
- Credential storage must be scoped to an authorised native identity.
- The broker must enforce client identity and process boundaries.
- Refresh, revocation and sign-out must be tested.
- Production Keychain operations must be verified on a provisioned, correctly signed build.

The existing foundation does not establish that these production requirements have been met.

### 7.4 Pi SDK host

The SDK integration uses a separate host controlled by the native application.

Requirements:

- Fixed executable and entrypoint selection.
- Restricted process environment.
- Private native-to-worker communication.
- No uncontrolled browser, shell, tool or network access.
- Explicit SDK lifecycle and cleanup.
- No access to SIWC credential material.
- Test-only synthetic provider paths remain disabled by default.
- Real provider activation requires separate permission and security clearance.

Offline SDK orchestration is not evidence that live subscription OAuth works.

### 7.5 Credential isolation

Credential ownership must remain specific to the relevant provider and authenticated account.

No credential belonging to one provider may be made available to another adapter.

## 8. Security and Privacy Requirements

| ID | Requirement |
|---|---|
| SEC-01 | No production credentials in source code, fixtures or logs |
| SEC-02 | No tokens or private keys exposed to the frontend |
| SEC-03 | Native credentials stored through approved macOS security mechanisms |
| SEC-04 | Process and client identities verified before privileged operations |
| SEC-05 | Authentication failures must fail closed |
| SEC-06 | Session cancellation prevents acceptance of late responses |
| SEC-07 | Logs must omit sensitive credential content |
| SEC-08 | No unapproved external service calls during synthetic tests |
| SEC-09 | Runtime integrity and binary provenance must be established |
| SEC-10 | Third-party dependencies must undergo security and licence review |
| SEC-11 | Provider terms and authentication eligibility must be satisfied |
| SEC-12 | Sensitive data must be excluded from publicly distributed artifacts |

### Security principle

**Synthetic evidence cannot be substituted for operating-system security evidence.**

Production security claims require verification against the actual signed application, native broker, credential store and runtime.

## 9. Platform Requirements

| Requirement | Target |
|---|---|
| Operating system | macOS |
| Minimum macOS version | 13.0, subject to compatibility validation |
| CPU architectures | x86_64 and arm64 |
| Application packaging | Universal 2 |
| User interface | Neutral dark |
| CI testing | GitHub Actions standard Intel macOS runner |
| Real credential testing | Separately authorised environment |

Node runtime and SDK compatibility must be verified against the minimum supported macOS version.

A successful build on macOS 15 does not demonstrate compatibility with macOS 13.

## 10. Testing Strategy

### 10.1 Test classifications

**Level 1 - Synthetic contract tests**

Validate provider selection, adapter interfaces, errors, bounds, cancellation and isolation using deterministic fixtures.

**Level 2 - Actual SDK offline tests**

Exercise the pinned Pi SDK against controlled synthetic providers without performing real authentication or inference.

**Level 3 - Native security integration tests**

Validate process identity, native broker behaviour, IPC, credential storage and cleanup.

**Level 4 - Provider-authorised live tests**

Where permitted, verify actual authentication, model discovery and inference using an explicitly approved test account.

### 10.2 CI requirements

GitHub Actions must:

- Operate within `cyko-design/ai-connectivity`.
- Use standard GitHub-hosted Intel macOS runners for the initial regression path.
- Run credential-free tests.
- Avoid paid inference and live authentication.
- Report default and optional test suites independently.
- Minimise workflow token permissions.
- Never access private QuantCrew source or secrets.

Additional Apple Silicon and minimum-macOS testing must be planned separately where required.

### 10.3 Evidence requirements

Every acceptance result must identify:

- Test environment and platform.
- Code revision.
- Test command or procedure.
- Pass/fail result.
- Remaining limitations.
- Whether the evidence is synthetic, native integration or live-provider evidence.

## 11. POC Acceptance Criteria

### 11.1 Technical feasibility

For each of the four approved connectivity methods:

- Authentication can be demonstrated where provider-authorised.
- The authenticated session is associated with the intended account.
- Available models can be identified accurately.
- A bounded inference request can be completed where permitted.
- The resulting output is demonstrably from the selected provider.
- Sign-out, expiry, failure and cancellation behave correctly.
- No unintended credential leakage or provider crossover occurs.

### 11.2 Subscription feasibility

For each subscription method:

- Provider eligibility is explicitly established.
- The authentication flow is permitted for the intended third-party application.
- Inference entitlement is established independently of login.
- The mechanism does not rely on an unauthorised workaround.
- Actual subscription-based inference is verified only where legally and technically permitted.

### 11.3 Security acceptance

- The native credential-owning broker is operational.
- Production Keychain access is validated.
- Required signing and entitlement arrangements are established.
- IPC identity and process boundaries are validated.
- Runtime provenance is verified.
- Sensitive data is not exposed through logging, UI or worker processes.

### 11.4 Platform acceptance

- Intel build and native regression tests pass.
- Apple Silicon build and native regression tests pass.
- Universal 2 packaging is validated.
- Minimum supported macOS compatibility is established.
- No unsupported runtime dependency is required.

### 11.5 Decision outcomes

Each method must receive one of the following verdicts:

| Verdict | Meaning |
|---|---|
| GO | Required feasibility and compliance evidence passed |
| CONDITIONAL GO | Technically feasible, but explicitly documented restrictions remain |
| NO-GO | A requirement is failed, unsupported or prohibited |
| UNVERIFIED | Insufficient evidence to conclude |

A technical result must not override a provider-policy NO-GO.

## 12. Development Status - 4 December 2026

Based on the reported and reviewed checkpoints:

| Area | Current position |
|---|---|
| Standalone Tauri foundation | Implemented |
| Universal 2 build foundation | Previously validated |
| Provider interface and synthetic fixtures | Implemented |
| Actual Pi SDK offline orchestration | Previously tested |
| SIWC native research foundation | Partially implemented |
| Native broker security architecture | Designed and partially implemented |
| Production Keychain and signing | Unverified |
| Live ChatGPT subscription access | Unverified |
| Live Claude subscription access | Unverified |
| Live inference acceptance | Unverified |
| Intel macOS CI | Next development checkpoint |
| Public source repository | Published |
| Clean publication security review | Completed for approved export |
| Production readiness | NO-GO |

The initial source export was published at commit:

`c8a1ae8142734e2f8969ed75b3cf7702e2e18231`

Historical test passes are not substitutes for fresh CI results against this published revision.

## 13. Known Risks and Dependencies

### Provider permission

Official approval or eligibility may prevent a proposed subscription method from being deployed even if an implementation works.

### Credential security

The production native broker requires verified identity, signing, entitlements and protected storage.

### Runtime provenance

Earlier validation encountered Node runtime signature and sandbox limitations. These require resolution through trusted test infrastructure, not relaxed security assumptions.

### Platform compatibility

A runtime that works on the development machine may not satisfy the stated macOS minimum.

### Dependency licensing

Source publication does not automatically authorise redistribution of installed SDKs, binaries or dependency closures.

### Repository isolation

The public AI Connectivity repository must remain completely separate from the private QuantCrew repository.

References to QuantCrew in explanatory documentation are permissible, but its application code, internal documents, secrets and history must never be included.

## 14. Development Roadmap

| Phase | Deliverable | Status |
|---|---|---|
| P0 | Standalone application and synthetic provider contracts | Substantially completed |
| P1 | Offline SDK and native isolation experiments | Substantially completed |
| P2 | Native authentication and credential-security foundation | In progress |
| P3 | Public source publication and licence review | Completed |
| P4 | GitHub Actions Intel regression testing | Next checkpoint |
| P5 | Native broker, Keychain and runtime verification | Pending |
| P6 | Provider eligibility and authorised live feasibility tests | Pending |
| P7 | Final POC feasibility report | Pending |
| Post-POC | Extract reusable integration library, if justified | Deferred |

Roadmap phases are evidence checkpoints, not release commitments.

## 15. Reusability Strategy

The POC may later provide reusable components for other applications.

Potential reusable modules include:

- Provider authentication adapters.
- Session lifecycle management.
- Native credential-handling infrastructure.
- Model catalogue interfaces.
- Inference request and cancellation contracts.
- Test fixtures and validation utilities.

Extraction must happen only after the relevant interfaces and security boundaries have been validated.

**Reusable design does not imply unrestricted commercial distribution or permission to reuse provider subscription credentials.**

## 16. Licensing and Distribution

The public repository is governed by its existing custom Source-Available Non-Commercial Licence.

- The project is not OSI-approved open-source software.
- Commercial use and redistribution are restricted by the project licence.
- Third-party components retain their own licence permissions.
- Source publication does not constitute a production release.
- Binary distribution requires a separate dependency, security and licensing assessment.

The authoritative licence and third-party notices remain the repository's existing `LICENSE.md`, `THIRD_PARTY_NOTICES.md` and `LICENSES/` contents.

## 17. Outstanding Decisions

| ID | Decision | Current status |
|---|---|---|
| D-01 | Final OpenAI SIWC eligibility for this application | Unresolved |
| D-02 | Anthropic permission for the approved subscription integration | Unresolved |
| D-03 | Production native broker signing and access-group provisioning | Unresolved |
| D-04 | Trusted Node runtime acceptance | Unresolved |
| D-05 | Minimum macOS 13.0 compatibility | Unverified |
| D-06 | Apple Silicon runtime validation | Unverified |
| D-07 | Reusable SDK packaging and public distribution | Deferred |

No unresolved decision should be silently treated as approved.

## 18. Change Control and Source of Truth

Once approved, this document becomes the product-requirements source of truth for AI Connectivity.

- Material requirement changes must be documented.
- Existing approved connectivity methods cannot be replaced without an explicit product decision.
- Implementation checkpoints must reference applicable requirement IDs.
- Test evidence must be distinguishable from implementation claims.
- Public documentation must reflect actual verified functionality.
- Changes affecting publication content must undergo security and licensing review.
- QuantCrew remains an independent project with its own requirements and development decisions.

---

## Final POC Exit Criteria

The POC is ready for a final feasibility decision when:

1. Every connectivity method has an evidence-supported GO, CONDITIONAL GO, NO-GO or UNVERIFIED verdict.
2. Provider-policy restrictions are documented and respected.
3. Native credential and process security have been evaluated against explicit acceptance criteria.
4. Relevant Intel and Apple Silicon compatibility evidence is available, with gaps recorded.
5. The final report clearly distinguishes successful implementations from blocked or prohibited methods.
6. The decision to extract reusable components can be justified without relying on unsupported subscription access.

**A final POC decision is not equivalent to production approval.**
