# AI Connectivity

> **Experimental Proof of Concept (POC) - Under active development**
>
> **Not production-ready.** Live subscription authentication, inference, secure credential storage and end-to-end provider connectivity have **not** been validated. Do not use this project with real accounts or credentials.

AI Connectivity is an experimental, standalone macOS project investigating reusable connections to multiple AI providers. It is separate from [QuantCrew](https://github.com/cyko-design/quantcrew) and may inform integrations in future applications.

## Objectives

- Explore a common interface for provider selection, authentication, model discovery and inference.
- Evaluate four distinct connectivity methods without conflating API-key access with subscription entitlements.
- Validate credential isolation, session handling, cancellation, failure behaviour and native macOS process boundaries.
- Establish technical **and** provider-policy feasibility before considering production use or reuse.

## Planned connectivity

| Provider | Method | Current status |
| --- | --- | --- |
| OpenAI | API key | POC method retained |
| ChatGPT | Subscription sign-in (SIWC) | Native foundation in development; live connectivity unverified |
| Anthropic | API key | POC method retained |
| Claude | Pine-style Pi SDK subscription OAuth | Approved POC method retained; live authentication and inference unverified |

**Claude integration method:** The POC retains the planned Pine-style Pi SDK approach. It is **not** a Claude CLI integration. Its inclusion does not imply Anthropic authorisation for third-party subscription usage.

Signing in to a provider is not proof of permission to use a paid subscription for third-party inference. Provider terms and eligibility must be established independently.

## Development status

The standalone Tauri foundation and synthetic workflows have been developed and tested in earlier checkpoints. Current work is focused on integration correctness and security verification.

Outstanding acceptance areas include:

- Live provider authentication and subscription-funded inference.
- Trusted runtime provenance and complete frontend/Node validation.
- Native broker signing, production Keychain ownership and cross-process isolation.
- Complete macOS regression testing in an appropriately isolated environment.
- Account-specific model discovery, actual usage/quota handling and persistent preferences.

**No production-ready release, working subscription integration or security certification is claimed.** The presence of experimental code or passing synthetic tests must not be interpreted as evidence of operational connectivity.

## Platform and testing

- **Target:** macOS, Intel and Apple Silicon.
- **Application foundation:** Tauri with a Neutral dark interface.
- **Validation:** Synthetic fixtures and native tests; proposed Intel macOS CI checks remain subject to security review.

The project is not a trading application and does not include QuantCrew's proprietary application workflow or repository content.

## Security and responsible use

Do not commit API keys, OAuth tokens, certificates, real account data, Keychain contents or other secrets. Do not enable experimental authentication or inference against real accounts without the required technical, security and provider-policy approvals.

The public repository is provided for research visibility, **not** as a supported installation or deployment guide.

## Licence

Copyright © 2026 cyko-design. All rights reserved.

This project is **source-available, not open-source under an OSI-approved licence**. The [Source-Available Non-Commercial Licence](LICENSE.md) permits limited personal, non-commercial research and evaluation. Commercial use and redistribution require prior written permission. Third-party components remain subject to their own licences and terms.

## Project separation

- **AI Connectivity:** This repository, dedicated to authentication and connectivity feasibility.
- **QuantCrew:** A separate, private multi-agent stock-research project.

The repositories have independent development histories, permissions and release decisions.
