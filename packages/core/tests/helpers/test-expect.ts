const baseExpect =
  process.versions.bun === undefined ? (await import("expect")).expect : (await import("bun:test")).expect;

type TestExpect = typeof baseExpect & ((actual: unknown, message?: string) => ReturnType<typeof baseExpect>);

export const expect = Object.assign(
  (actual: unknown, _message?: string) => baseExpect(actual),
  baseExpect,
) as TestExpect;
