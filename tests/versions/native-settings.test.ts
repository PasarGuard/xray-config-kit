import { expect, test } from "bun:test";
import { upgradeXrayConfig, validateStrictXrayConfig } from "../../src/index.js";

test("upgrades legacy settings without changing the source", () => {
  const old = {
    outbounds: [
      {
        protocol: "vless",
        mux: { enabled: true, concurrency: 8 },
        settings: {
          vnext: [{ address: "example.com", port: 443, users: [{ id: "uuid" }] }],
        },
      },
      { protocol: "freedom", settings: { finalRules: [{ action: "block", blockDelay: 0 }] } },
    ],
  };
  const { config, issues } = upgradeXrayConfig(old);
  expect(issues).toEqual([]);
  expect(config.outbounds).toMatchObject([
    { settings: { address: "example.com", id: "uuid", multiplex: { maxInnerConns: 128 } } },
    { settings: { firewall: [{ delay: 0 }] } },
  ]);
  expect(old.outbounds[0]?.mux?.enabled).toBe(true);
  expect(upgradeXrayConfig(config).config).toEqual(config);
  expect(validateStrictXrayConfig(config).ok).toBe(true);
  expect(validateStrictXrayConfig(old).ok).toBe(false);
});
test("rejects ambiguous migrations, invalid limits and client-only TURN on servers", () => {
  expect(upgradeXrayConfig({ outbounds: [{ protocol: "http", settings: { servers: [{}, {}] } }] }).issues).toHaveLength(
    1,
  );
  for (const ob of [
    { protocol: "vmess", settings: { multiplex: { maxInnerConns: -1 } } },
    { protocol: "freedom", settings: { firewall: [{ action: "allow", reply: { type: "http" } }] } },
  ])
    expect(validateStrictXrayConfig({ outbounds: [ob] }).ok).toBe(false);
  expect(
    validateStrictXrayConfig({
      inbounds: [{ protocol: "tun", streamSettings: { finalmask: { udp: [{ type: "turn" }] } } }],
    }).ok,
  ).toBe(false);
});
