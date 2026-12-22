import { z } from "zod";
import { isJsonObject } from "./json.js";
import { makeIssue } from "./issues.js";
import type { Issue, JsonObject } from "./types.js";

/** JSON constraints enforced by the native multiplex generation of Xray. */
export function validateNativeSettings(config: JsonObject): Issue[] {
  const issues: Issue[] = [];
  const fail = (path: string, message: string) =>
    issues.push(
      makeIssue({
        path,
        message,
        category: "semantic",
        severity: "error",
        code: "XCK_XRAY_INVALID_SETTINGS",
      }),
    );
  if (config.reverse != null) fail("/reverse", "Use VLESS reverse settings instead of legacy reverse.");
  for (const section of ["inbounds", "outbounds"]) {
    const rows = config[section];
    if (!Array.isArray(rows)) continue;
    rows.forEach((row, i) => {
      if (!isJsonObject(row)) return;
      const path = "/" + section + "/" + (i + 1);
      const settings = isJsonObject(row.settings) ? row.settings : {};
      const stream = isJsonObject(row.streamSettings) ? row.streamSettings : {};
      const network = stream.method || stream.network;
      const protocol = String(row.protocol).toLowerCase();
      if (section === "outbounds") {
        const native = ["vless", "vmess"].includes(protocol);
        const key = native ? "vnext" : "servers";
        if ((native || ["trojan", "shadowsocks", "http", "socks"].includes(protocol)) && key in settings)
          fail(path + "/settings/" + key, "Use flat outbound settings.");
        if ("mux" in row) fail(path + "/mux", "Legacy mux is ignored. Use settings.multiplex on VMess or VLESS.");
        const mux = settings.multiplex;
        if (mux != null) {
          const base = path + "/settings/multiplex";
          if (!native || !isJsonObject(mux)) fail(base, "Multiplex requires a VLESS or VMess settings object.");
          else {
            for (const field of ["maxInnerConns", "xudpMaxInnerConns", "maxReuseTimes", "xudpMaxReuseTimes"]) {
              const value = mux[field];
              const max = field.endsWith("Conns") ? 32767 : 2147483647;
              if (value != null && (typeof value !== "number" || !Number.isInteger(value) || value < 0 || value > max))
                fail(base + "/" + field, "Expected an integer between 0 and " + max);
            }
            if (
              !["reject", "allow", "skip", ""].includes(String(mux.xudpProxyUDP443 ?? "")) ||
              (network === "xdrive" && mux.xudpProxyUDP443 === "skip" && !settings.reverse)
            )
              fail(base + "/xudpProxyUDP443", "Unsupported UDP 443 policy for this transport.");
          }
        }
        if (Array.isArray(settings.firewall))
          settings.firewall.forEach((rule, j) => {
            const base = path + "/settings/firewall/" + (j + 1);
            if (!isJsonObject(rule) || !["block", "allow"].includes(String(rule.action)))
              return fail(base, "Expected allow or block.");
            if (rule.action === "allow" && (rule.delay != null || rule.logLevel || rule.reply))
              fail(base, "Only block rules support delay, logLevel and reply.");
            if (isJsonObject(rule.reply)) {
              const reply = rule.reply;
              if (!["none", "http", "custom", ""].includes(String(reply.type ?? "")))
                fail(base + "/reply", "Unknown reply type.");
              if (
                reply.type === "custom" &&
                !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(
                  String(reply.customResponseData ?? ""),
                )
              )
                fail(base + "/reply/customResponseData", "Expected Base64 data.");
            }
          });
      }
      if (
        protocol === "tun" &&
        settings.guid &&
        !/^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$/i.test(String(settings.guid))
      )
        fail(path + "/settings/guid", "Expected a hyphenated Wintun GUID.");
      if (
        protocol === "wireguard" &&
        Array.isArray(settings.remoteDNS) &&
        settings.remoteDNS.some((ip) => !z.string().ip().safeParse(ip).success)
      )
        fail(path + "/settings/remoteDNS", "WireGuard DNS servers must be IP addresses.");
      const fm = isJsonObject(stream.finalmask) ? stream.finalmask : {};
      const xhttp = network === "xhttp" || network === "splithttp";
      const http = stream.xhttpSettings ?? stream.splithttpSettings;
      if (xhttp && isJsonObject(http)) {
        const bytes = (isJsonObject(http.extra) ? http.extra : http).scMaxEachPostBytes;
        if (
          (bytes != null && !/^\d+(-\d+)?$/.test(String(bytes))) ||
          (bytes != null && /^0+-[1-9]/.test(String(bytes)))
        )
          fail(path + "/streamSettings/xhttpSettings/scMaxEachPostBytes", "Expected a positive size or range.");
      }
      const udp = Array.isArray(fm.udp) ? fm.udp : [];
      if (
        isJsonObject(fm.quicParams) &&
        fm.quicParams.congestion === "brutal" &&
        (xhttp || udp.some((layer) => isJsonObject(layer) && layer.type === "xdns"))
      )
        fail(path + "/streamSettings/finalmask/quicParams/congestion", "Use force-brutal, bbr or reno.");
      for (const kind of ["tcp", "udp"]) {
        const layers = fm[kind];
        if (!Array.isArray(layers)) continue;
        layers.forEach((layer, j) => {
          if (!isJsonObject(layer)) return;
          const base = path + "/streamSettings/finalmask/" + kind + "/" + (j + 1);
          const s = isJsonObject(layer.settings) ? layer.settings : {};
          if (
            layer.type === "turn" &&
            (section === "inbounds" ||
              j !== layers.length - 1 ||
              !Array.isArray(s.servers) ||
              !s.servers.length ||
              s.servers.some((v) => !isJsonObject(v) || !v.server || !v.username || !v.password))
          )
            fail(base, "TURN requires authenticated servers and must be the last client UDP layer.");
          if (layer.type === "proxy-protocol" && s.version != null && ![0, 1, 2].includes(Number(s.version)))
            fail(base, "PROXY protocol requires version 1 or 2.");
          if (layer.type === "xdns" && Array.isArray(s.domains)) {
            for (const domain of s.domains) {
              if (!isJsonObject(domain) || !domain.alphabet) continue;
              const alphabet = String(domain.alphabet).toLowerCase();
              if (!/^[a-z0-9]{32}$/.test(alphabet) || new Set(alphabet).size !== 32)
                fail(base, "XDNS alphabet requires 32 distinct ASCII letters or digits.");
            }
          }
          if (layer.type === "xmc") {
            if (
              Array.isArray(s.paddings) &&
              s.paddings.some(
                (turn) =>
                  !isJsonObject(turn) ||
                  !["c2s", "s2c"].includes(String(turn.direction)) ||
                  !/^\d+(-\d+)?$/.test(String(turn.length)) ||
                  (turn.delay != null && !/^\d+(-\d+)?$/.test(String(turn.delay))),
              )
            )
              fail(base, "Each XMC turn needs a c2s or s2c direction and numeric length and delay ranges.");
            if (s.noPadding && Array.isArray(s.paddings) && s.paddings.length)
              fail(base, "noPadding conflicts with paddings.");
            if (isJsonObject(s.yggdrasil) && (!s.yggdrasil.api || !!s.yggdrasil.username !== !!s.yggdrasil.password))
              fail(base, "Set a Yggdrasil API and supply username and password together.");
          }
        });
      }
    });
  }
  return issues;
}
