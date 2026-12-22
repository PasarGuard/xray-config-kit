import { isJsonObject } from "./json.js";
import { makeIssue } from "./issues.js";
import type { Issue, JsonObject, JsonValue } from "./types.js";

type Mutable = Record<string, JsonValue | undefined>;

/** Upgrade after raw-source restoration so an untouched import also targets the selected core. */
export function upgradeXrayConfig(input: JsonObject): { config: JsonObject; issues: Issue[] } {
  const issues: Issue[] = [];
  const fail = (path: string, message: string) =>
    issues.push(
      makeIssue({
        path,
        message,
        category: "semantic",
        severity: "error",
        code: "XCK_XRAY_MIGRATION",
      }),
    );
  if (input.reverse != null)
    fail("/reverse", "Replace legacy reverse bridges and portals with VLESS reverse settings.");
  if (!Array.isArray(input.outbounds)) return { config: input, issues };
  const outbounds = input.outbounds.map((ob, index) => {
    if (!isJsonObject(ob)) return ob;
    const path = "/outbounds/" + (index + 1);
    const { mux, ...rest } = ob;
    const result: Mutable = rest;
    const protocol = String(ob.protocol).toLowerCase();
    const settings: Mutable = isJsonObject(ob.settings) ? { ...ob.settings } : {};
    const native = ["vless", "vmess"].includes(protocol);
    const key = native ? "vnext" : "servers";
    if ((native || ["trojan", "shadowsocks", "http", "socks"].includes(protocol)) && key in settings) {
      const entries = settings[key];
      const endpoint = Array.isArray(entries) && entries.length === 1 ? entries[0] : null;
      const users = isJsonObject(endpoint) ? endpoint.users : null;
      if (
        !isJsonObject(endpoint) ||
        (users != null && (!Array.isArray(users) || users.length > 1 || (users.length && !isJsonObject(users[0]))))
      ) {
        fail(path + "/settings/" + key, "Split legacy endpoints and users into separate flat outbounds.");
        return ob;
      }
      const { users: ignored, ...flat } = endpoint;
      delete settings[key];
      Object.assign(settings, { ...flat, ...(Array.isArray(users) ? users[0] : {}), ...settings });
    }
    if (native && isJsonObject(mux) && mux.enabled && !settings.multiplex) {
      const tcp = Number(mux.concurrency ?? 0);
      settings.multiplex = {
        maxInnerConns: tcp < 0 ? 0 : Math.max(128, tcp),
        xudpMaxInnerConns: Math.max(0, Number(mux.xudpConcurrency ?? 0)),
        xudpProxyUDP443: mux.xudpProxyUDP443 ?? "reject",
      };
    }
    if (protocol === "blackhole" || protocol === "block") {
      delete result.streamSettings;
      return {
        ...result,
        protocol: "freedom",
        settings: {
          firewall: [
            {
              action: "block",
              delay: 0,
              logLevel: "none",
              ...(settings.response ? { reply: settings.response } : {}),
            },
          ],
        },
      };
    }
    if (protocol === "freedom" || protocol === "direct") {
      const rules = settings.firewall ?? settings.finalRules;
      if (Array.isArray(rules)) {
        delete settings.finalRules;
        settings.firewall = rules.map((rule) => {
          if (!isJsonObject(rule) || !("blockDelay" in rule)) return rule;
          const { blockDelay, ...rest } = rule;
          return { ...rest, delay: rule.delay ?? blockDelay };
        });
      }
      if (settings.proxyProtocol === 1 || settings.proxyProtocol === 2) {
        const stream = isJsonObject(result.streamSettings) ? result.streamSettings : {};
        const mask = isJsonObject(stream.finalmask) ? stream.finalmask : {};
        const tcp = Array.isArray(mask.tcp) ? [...mask.tcp] : [];
        if (!tcp.some((layer) => isJsonObject(layer) && layer.type === "proxy-protocol"))
          tcp.push({ type: "proxy-protocol", settings: { version: settings.proxyProtocol } });
        result.streamSettings = { ...stream, finalmask: { ...mask, tcp } };
        delete settings.proxyProtocol;
      }
    }
    if (Object.keys(settings).length) result.settings = settings;
    return result;
  });
  return { config: { ...input, outbounds }, issues };
}
