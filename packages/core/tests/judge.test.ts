import { test } from "node:test";
import { expect } from "./helpers/test-expect.ts";
import { parseJudgeResponse } from "../src/judge.ts";

test("property: judge parsing preserves explicit denials across generated JSON reasons", () => {
  for (let index = 0; index < 100; index++) {
    const reason = `deny-${index}-\"${"x".repeat(index)}`;
    expect(parseJudgeResponse(`before ${JSON.stringify({ ok: false, reason })} after`)).toEqual({
      safe: false,
      reasoning: reason,
      fromLLM: true,
    });
  }
});
