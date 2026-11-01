import { describe, expect, it } from "bun:test";
import type {
  XrayParityInboundProtocol,
  XrayParityOutboundProtocol,
  XrayParityReleaseTag,
  XrayParitySecurityType,
  XrayParityTopLevelKey
} from "../../src/index.js";

describe("xray parity generated type exports", () => {
  it("exports generated release, protocol, security, and top-level unions", () => {
    const releaseTag: XrayParityReleaseTag = "v26.10.21";
    const inboundProtocol: XrayParityInboundProtocol<"v26.10.21"> = "vless";
    const outboundProtocol: XrayParityOutboundProtocol<"v26.10.21"> = "freedom";
    const securityType: XrayParitySecurityType<"v26.10.21"> = "reality";
    const topLevelKey: XrayParityTopLevelKey<"v26.10.21"> = "routing";

    expect({ releaseTag, inboundProtocol, outboundProtocol, securityType, topLevelKey }).toEqual({
      releaseTag: "v26.10.21",
      inboundProtocol: "vless",
      outboundProtocol: "freedom",
      securityType: "reality",
      topLevelKey: "routing"
    });
  });
});
