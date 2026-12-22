# PasarGuard Xray Config Kit

Browser-safe TypeScript helpers for generating, validating, importing, analyzing, and exporting Xray-core configuration JSON.

## Package

```ts
import {
  createDefaultInbound,
  createDefaultXrayCoreConfigJson,
  generateClientLink,
  validateStrictXrayConfig
} from "@pasarguard/xray-config-kit";
```

## Commands

```powershell
bun install
bun run typecheck
bun run build
bun test
```

## Exports

- `@pasarguard/xray-config-kit`
- `@pasarguard/xray-config-kit/frontend`
- `@pasarguard/xray-config-kit/generators`
- `@pasarguard/xray-config-kit/exporters/uris`
- `@pasarguard/xray-config-kit/node`

Use the root export in frontend code. Use `/node` only in backend code.

### Xray v26.12.22

Version 0.5.0 targets v26.12.22 by default. Pass `xrayVersion: "26.11.9"` to compile for the preceding release. Use `upgradeXrayConfig(json)` to preview flat outbound settings, native VLESS/VMess multiplex and Freedom firewall rules. Check the returned issues before saving. Split multiple legacy endpoints manually and replace top-level reverse with VLESS reverse settings. TURN is client-only. XMC peers must use compatible protocol and padding settings.
