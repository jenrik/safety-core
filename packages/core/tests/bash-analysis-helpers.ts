import type { BashPolicyAnalysisOptions } from "../src/authorization.js";
import { analyzeBashWithPolicies as analyze } from "../src/authorization.js";
import {
  BashParserFailure,
  BundledBashParser,
  resolveBundledBashAssets,
  type BashParser,
  type BundledBashAssets,
} from "../src/shell.js";

export function createBashTestHarness() {
  let parser: BashParser | undefined;
  let initialization: Promise<void> | undefined;
  const requireParser = () => {
    if (parser !== undefined) {
      return parser;
    }
    throw new BashParserFailure("Bash test parser is not ready; await initialize() before parsing");
  };

  return Object.freeze({
    initialize(moduleUrlOrAssets: string | BundledBashAssets): Promise<void> {
      if (initialization !== undefined) {
        return initialization;
      }
      const assets =
        typeof moduleUrlOrAssets === "string" ? resolveBundledBashAssets(moduleUrlOrAssets) : moduleUrlOrAssets;
      initialization = BundledBashParser.create(assets).then((value) => {
        parser = value;
      });
      return initialization;
    },
    get parser(): BashParser {
      return requireParser();
    },
    parseBashProgram(source: string) {
      return requireParser().parse(source);
    },
    analyzeBashWithPolicies(options: Omit<BashPolicyAnalysisOptions, "parser">) {
      return analyze({ ...options, parser: requireParser() });
    },
  });
}
