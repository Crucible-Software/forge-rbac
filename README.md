# Forge RBAC (Ignition 8.3)

[![Build](https://github.com/Crucible-Software/forge-rbac/actions/workflows/build.yml/badge.svg)](https://github.com/Crucible-Software/forge-rbac/actions/workflows/build.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Ignition](https://img.shields.io/badge/Ignition-8.3%2B-orange.svg)](https://inductiveautomation.com/)

Open-source (MIT) **tiered RBAC & supervisor escalation module** (`io.forgeui.rbac`) for **Ignition 8.3 Perspective**.

Separates **who can do what on which ISA-95 asset** (pulled from any external MES/REST/GraphQL API, JSON policy file, or built-in defaults and cached locally on the Gateway for 0ms evaluation & outage resilience) from **where permissions attach in Perspective**—eliminating per-button expression sprawl across hundreds of HMI views.

## Quick Start

1. Download the signed **`Forge-RBAC-Ignition83-0.2.1.modl`** from [GitHub Releases](https://github.com/Crucible-Software/forge-rbac/releases/latest) and install it via **Gateway → Config → Modules → Install or Upgrade a Module** (accept the **Crucible Software** self-signed module certificate on first install—no `ignition.conf` edits or `allowunsignedmodules` flag required).
   - Signing certificate: `CN=Crucible Software, O=Crucible Software, C=US` (RSA-4096 / SHA-256)
   - SHA-256 fingerprint: `23:83:D4:AA:AE:21:B9:F4:36:59:40:F4:9F:33:C8:3E:41:2A:5A:8B:21:FC:76:70:D7:7E:23:42:2D:41:9A:11`
2. *(Optional)* Download **`forge-rbac-showcase-project.zip`** from the same release and import it via **Gateway → Config → Projects → Import** to explore `forge.rbac.zone`, `forge.rbac.gate`, `forge.rbac.escalation-host`, `forge.rbac.admin-matrix`, and live `rbacCan()` / `rbacReason()` expressions.

## Screenshots (Live Ignition 8.3.3)

### Tier-1 RBAC Zone (View-Only Shield + Nested Tier-3 Escalate Gate + Live `rbacCan()` Expression)
![Forge RBAC Tier-1 Zone View-Only Shield and Tier-3 Gate](docs/media/showcase-rbac-zone.png)

### Global Supervisor Escalation Modal (RFID Badge Tap / IdP Credentials + Reason + Zone Unlock)
![Forge RBAC Supervisor Badge Escalation Modal](docs/media/showcase-rbac-escalation.png)

### Live RBAC Policy Matrix & 6-Step Access Simulator (`forge.rbac.admin-matrix`)
![Forge RBAC Live Policy Matrix](docs/media/admin-matrix-roles.png)

![Forge RBAC Live Access Simulator](docs/media/admin-matrix-simulator.png)

---

## Core Capabilities

### 1. Normalized Policy Engine (`io.forgeui.rbac.common`)
- **6-step deterministic precedence:** `Active Escalation Token > User Explicit Deny > User Explicit Allow > Role Explicit Deny > Role Allow (most specific ISA-95 prefix) > Default Deny`.
- **Role Hierarchy & Alias Normalization:** Transitive downward role inheritance plus `roleAliases` to bridge legacy Ignition role names (`operations.supervisor`, `it.admin`) and modern IdP/MES roles (`ops-supervisor`, `admin`).
- **ISA-95 Scope Matching:** Automatic `[TagProvider]` prefix stripping (`[Plant01]SITE01/AREA_A/TK_101` → `SITE01/AREA_A/TK_101`) with wildcard prefix matching (`SITE01/AREA_A/*`).
- **Outage Resilience:** Last-known-good snapshot cached in Gateway memory + persisted on disk, with per-permission `defaultOnStale: "allow-cached" | "fail-closed"`.

### 2. Pluggable Policy Providers (`io.forgeui.rbac.gateway`)
Configure via environment variables or JVM system properties:
- `FORGE_RBAC_POLICY_URL` (+ `FORGE_RBAC_AUTH_HEADER` / `FORGE_RBAC_AUTH_VALUE`): Conditional ETag/`ifVersion` HTTP(S) polling against any MES, OPA, or REST policy server (60s refresh + on-demand `system.forge.rbac.reload()`).
- `FORGE_RBAC_POLICY_FILE`: Hot-reloaded local JSON `PolicySnapshot` file.
- Built-in vendor-neutral industrial starter policy (`DefaultStarterPolicy`) for immediate local testing.

### 3. Tiered Perspective Wrapping Components (`forge.rbac.*`)
| Component | Type ID | Role |
|---|---|---|
| **RBAC Zone** | `forge.rbac.zone` | Tier-1 container shielding nested native Perspective controls or an embedded View in `readonly`/`disable`/`hide`/`escalate` mode, cascading `domain` + ISA-95 `scope` to descendants, with a single compact View-Only banner, **Supervisor Override** button, live override countdown, and **Lock Now**. |
| **RBAC Gate** | `forge.rbac.gate` | Tier-3 surgical wrapper inheriting `domain` + `scope` from any enclosing `forge.rbac.zone`, supporting `hide`, `disable`, `readonly`, and click-to-`escalate` modes with lock/key badges and reason tooltips. |
| **Escalation Host** | `forge.rbac.escalation-host` | Global session modal (mount once per session) supporting **RFID Badge Tap** (masked keyboard-wedge input) and **IdP Credentials**, reason presets, single-use vs. zone-window unlocks, and Gateway verification. |
| **RBAC Policy Matrix** | `forge.rbac.admin-matrix` | Turnkey 5-tab live admin console: interactive Role × Permission matrix, per-user Allow/Deny overrides, Tier-2 `Audit` / `Enforce` auto-wrap rule manager with live view/component glob tester, 6-step "Explain Why" Access Simulator, and live Escalation/Audit Feed. Emits clean component persistence events (`onRoleGrantChange`, `onUserOverrideSave`, `onTargetBindingSave`, etc.) for external MES/DB backends. |

### 4. Ignition Expression Functions & Jython API
- **Expressions (works on any native `ia.*` component):**
  - `rbacCan(permission, [scope[, rolesOrSubject]])` → `Boolean`
  - `rbacReason(permission, [scope[, rolesOrSubject]])` → `String`
  - `rbacMode(permission, [scope[, rolesOrSubject]])` → `"allow" | "hide" | "disable" | "readonly" | "escalate"`
- **Jython Gateway & Designer API (`system.forge.rbac.*`):**
  ```python
  # Server-side enforcement (raises PermissionDeniedException + logs audit record)
  decision = system.forge.rbac.require(self.session, "equipment.pid.tune", scope=tag_path)

  # Explain full evaluation trace for matrix simulators
  trace = system.forge.rbac.explain(self.session, "equipment.pid.tune", scope=tag_path)

  # Hot-update policy & push immediately to active Perspective sessions (no re-login)
  system.forge.rbac.setRoleOverride("ops-operator", "equipment.pid.tune", "SITE01/AREA_A/*", "allow", "admin")
  system.forge.rbac.setUserOverride("j.patel@plant01.local", "equipment.pid.tune", "SITE01/AREA_A/TK_101", "allow", "Certified backup", "admin")
  events = system.forge.rbac.auditLog(50)
  ```
- **Zero-Coupling Sibling Module Bridge (`window.ForgeRbacRuntime`):** Automatically exposes live evaluation, escalation, and Tier-2 `AUDIT`/`ENFORCE` target-binding matching so sibling UI suites (such as `forge-ui-kit`) can integrate with zero build-time coupling.

---

## Build & Verify

```sh
# 1. Web typecheck + unit tests
cd web && npm install --legacy-peer-deps && npm run typecheck && npm test

# 2. Kotlin tests + Ignition 8.3 .modl
cd .. && ./gradlew test zipModule

# 3. Live Ignition 8.3 Docker gateway + Playwright E2E showcase
make e2e
```

## License

MIT — see [LICENSE](LICENSE).
