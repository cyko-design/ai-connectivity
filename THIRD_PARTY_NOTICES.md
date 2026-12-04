# Third-party notices

The public project's existing README and Source-Available Non-Commercial Licence apply to original material owned by its copyright holder. They do not replace the separate licences below. Do not describe the entire project as MIT-licensed or as OSI-approved open-source software.

## Redistributed shadcn UI source

These locally adapted files retain the upstream MIT licence:

- `src/components/ui/button.tsx`
- `src/components/ui/card.tsx`
- `src/components/ui/badge.tsx`

Copyright (c) 2023 shadcn. The full copyright, permission and warranty notice is reproduced unchanged in [LICENSES/shadcn-ui-MIT.txt](LICENSES/shadcn-ui-MIT.txt). Keep this notice and that licence with any redistribution of these files or substantial portions. The project's non-commercial restrictions do not replace the upstream MIT permissions for these components.

Upstream sources are in [shadcn-ui/ui](https://github.com/shadcn-ui/ui/tree/main/apps/v4/registry/new-york-v4/ui). The source comparison found the same component contents after normalising the local utility import path and formatting. The reviewed Git blob identifiers are file-object identities, not branch or commit identifiers:

| File | Reviewed upstream Git blob |
| --- | --- |
| button.tsx | e3345d985d14c33e3cb9d8c45cf973807326c944 |
| card.tsx | 6aebd4cf612dfa24d40ffdf357c6f6363e144d6a |
| badge.tsx | 1a94cc539326e26227271a0b3599be99e0e55fb6 |
| LICENSE.md | fad4d887a681dd49233e5ed01ee2c7a1513089a0 |

## Referenced Pi SDK dependencies

The Node host declares `@earendil-works/pi-coding-agent@1.6.1` and `@earendil-works/pi-ai@1.6.1`. Their upstream repository licence is MIT, Copyright (c) 2025 Mario Zechner. The reviewed [v1.6.1 licence](https://github.com/earendil-works/pi/blob/v1.6.1/LICENSE) has Git blob identifier `b0a8e9b81083294360c69b4ec45d3d39a2b28197`; its complete text is provided for reference in [LICENSES/pi-sdk-1.6.1-MIT.txt](LICENSES/pi-sdk-1.6.1-MIT.txt).

This source-only export references the SDK through dependency declarations and lockfiles. It does not redistribute its installed source, native assets, archives or executable code. The host adapter and SDK are distinct components. If SDK material is later redistributed, preserve its applicable copyright and MIT notice, and review the actual transitive contents being shipped. The reference licence included here does not declare that SDK files are bundled.

Neither MIT licensing nor technical SDK integration grants provider subscription or authentication permission. Claude Pi SDK subscription OAuth remains the approved POC method, independently of the unresolved live-provider gates.

## Other source dependencies

Dependency declarations, lockfile checksums and installed-file hash indexes are metadata, not copies of every dependency's source. Installed dependencies, caches and compiled outputs are excluded from the proposed export. Lockfile presence does not make those dependencies subject to the project's custom non-commercial licence.

The reviewed npm metadata includes MIT, Apache-2.0, ISC, BSD, BlueOak, Unlicense, MPL-2.0 and CC-BY-4.0 families. In particular, caniuse-lite declares CC-BY-4.0 and lightningcss declares MPL-2.0. The inspected Rust closure also includes MPL-2.0 and Unicode licences. Do not infer complete per-platform binary or dependency-redistribution clearance from this notice.

If a later distribution includes dependency source, compiled bundles or native assets, inventory the shipped closure and preserve all applicable licences, copyright notices, attribution, NOTICE material and modification/source-availability requirements. MPL-covered files retain their own terms; CC-BY material retains applicable attribution requirements. That later redistribution is outside this source-export preparation.

## Scope and status

These notices document identified third-party terms; they do not establish ownership of original POC material or clear undisclosed private material. Publication remains conditional on the separate ownership/provenance review and the exact export manifest. No provider authentication, inference, security certification or production readiness is implied.

