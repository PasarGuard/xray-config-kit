import { describe, expect, it } from "bun:test";
import { getXrayParityRelease, validateStrictXrayConfig } from "../../src/index.js";
import { latestGeneratedRelease } from "../helpers/xray-releases.js";

describe("xray top-level app sections", () => {
  it("accepts active top-level keys and rejects the legacy reverse placeholder", () => {
    const release = getXrayParityRelease({ releaseTag: latestGeneratedRelease.tag });
    const config = Object.fromEntries(release.topLevelKeys.filter(key => key !== "reverse").map((key) => {
      if (key === "inbounds" || key === "outbounds") return [key, []];
      return [key, {}];
    }));

    const result = validateStrictXrayConfig(config, { releaseTag: release.tag });

    expect(result.ok, result.issues.map((issue) => `${issue.path}: ${issue.message}`).join("; ")).toBe(true);
    expect(validateStrictXrayConfig({ reverse: {} }).ok).toBe(false);
  });
});
