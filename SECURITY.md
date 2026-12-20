# Security Policy

## Scope

`whitemagic-pay` provides Python and TypeScript client helpers for paying
x402-gated HTTP/MCP endpoints (including `https://mcp.whitemagic.dev/mcp`).
Security-relevant classes include:

- **Fail-closed payment policy**: malformed `PAYMENT-REQUIRED` headers,
  untrusted/unexpected networks, excessive price caps, redirects, or ambiguous
  payment terms must abort without signing or leaking authorization.
- **Expiration & replay bounds**: `validBefore` / `maxTimeoutSeconds` clamping
  and nonce/authorization integrity so signed payloads cannot be over-extended
  or replayed outside client intent.
- **Key & wallet safety**: callers must never have private keys logged,
  exfiltrated, or exposed outside the signer interface.
- **Supply chain**: npm (`whitemagic-pay`) and PyPI (`whitemagic-pay`) packages
  published via OIDC Trusted Publishing from pinned GitHub Actions workflows.

## Reporting a Vulnerability

Please report suspected vulnerabilities privately. **Do NOT file a public issue.**

1. GitHub Security Advisory (preferred):
   https://github.com/lbailey94/whitemagic-pay/security/advisories/new
2. Email: `security@whitemagic.dev`

Include affected version/runtime (Python or TypeScript), reproduction steps,
potential impact, and a minimal proof of concept if available.

## Response SLA

- **Acknowledgment:** within 48 hours.
- **Detailed assessment:** within 7 days.
- **Remediation:** coordinated patch release across npm and PyPI via OIDC
  Trusted Publishing, plus advisory publication after fix availability.

## Supported Versions

Only the latest minor release on npm and PyPI receives security fixes. Older
versions are archival.
