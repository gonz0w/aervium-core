# Console Architecture Baseline

## Boundary

```text
Browser
  |
Go/HTMX Console
  |
AWS-compatible public APIs  ---- operator-only pages ----> Admin API
  |
IAM/STS + service controllers
```

The console never writes directly to control-plane databases or calls bhyve/ZFS/PF/NSD/etc. directly.

## Server-driven UI

- Go owns routes, sessions, validation, authorization checks, API calls, template rendering, and response headers.
- HTML5 forms/links remain primary web primitives.
- HTMX adds fragment updates, dependent fields, dialogs, lazy loading, polling, and inline actions.
- CSS is project-owned and small.
- tiny isolated JS helpers are permitted only when HTML/CSS/HTMX cannot reasonably provide the capability.

## Assets

Critical templates/CSS/HTMX/icon assets may be embedded in the Go binary for an appliance-like deployment. Larger docs/download/release assets should use the platform's S3-compatible storage when appropriate, both for scale and dogfooding.

## Sessions/security

Long-lived cloud access keys must not be exposed to browser JavaScript. Server/API layers enforce authn/authz, CSRF protection, resource ownership, validation, output escaping, and audit.
