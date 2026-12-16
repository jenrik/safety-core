import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { describe, test } from "node:test";
import { fileURLToPath } from "node:url";
import { expect } from "./helpers/test-expect.ts";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "../../..");
const biomeConfig = JSON.parse(readFileSync(resolve(root, "biome.json"), "utf8"));
const biomeExecutable = resolve(root, "node_modules/.bin/biome");

function fix(source: string) {
  const result = spawnSync(
    biomeExecutable,
    ["lint", "--write", "--unsafe", "--stdin-file-path=packages/core/tests/biome-block-statements-fixture.ts"],
    { cwd: root, encoding: "utf8", input: source },
  );
  expect(result.error).toBeUndefined();
  expect(result.status).toBe(0);
  return result.stdout;
}

describe("Biome block statement rule", () => {
  test("is enabled as an error", () => {
    expect(biomeConfig.linter.rules.style.useBlockStatements).toBe("error");
  });

  test("rejects inline and next-line if bodies without braces", () => {
    const inline = `
			export function inline(condition: boolean) {
				if (condition) do_x();
			}
		`;
    const nextLine = `
			export function nextLine(condition: boolean) {
				if (condition)
					do_x();
			}
			export function do_x() {
				return;
			}
		`;

    expect(fix(inline)).not.toBe(inline);
    expect(fix(nextLine)).not.toBe(nextLine);
  });

  test("allows if bodies enclosed in braces", () => {
    const source = `
			export function allowed(condition: boolean) {
				if (condition) {
					return;
				}
			}
		`;

    expect(fix(source)).toBe(source);
  });

  test("property: requires braces across single-statement body and line-layout combinations", () => {
    const bodies = ["do_x();", "return;", "throw new Error();"];
    const layouts = [(body: string) => `if (condition) ${body}`, (body: string) => `if (condition)\n    ${body}`];
    const source = bodies
      .flatMap((body, bodyIndex) =>
        layouts.map(
          (layout, layoutIndex) =>
            `export function example_${bodyIndex}_${layoutIndex}(condition: boolean) {
							${layout(body)}
						}`,
        ),
      )
      .join("\n");

    for (const example of source.split("\nexport function").filter(Boolean)) {
      const unbraced = `export function${example}`;
      expect(fix(unbraced)).not.toBe(unbraced);
    }
  });
});
