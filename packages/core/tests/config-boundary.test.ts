import { test } from "node:test";
import { expect } from "./helpers/test-expect.ts";

import * as config from "../src/config.ts";

test("the public config boundary is the strict authoritative global config", () => {
  expect(config.loadGlobalPolicyConfig).toBeInstanceOf(Function);
  expect("loadBashProfileSnapshot" in config).toBe(false);
  expect("createBashProfileSnapshotSource" in config).toBe(false);
});
