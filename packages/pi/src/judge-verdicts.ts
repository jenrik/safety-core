import type { JudgeVerdict } from "@safety-core/core";

// Pi renders a tool call after the policy decision and the judge verdict have
// both been made, and the renderer only sees the tool call ID. This store is
// the hand-off between the blocking path and renderCall, so it belongs to the
// adapter that has that renderer.
const verdicts = new Map<string, JudgeVerdict>();

/** Store a verdict for the given tool call. */
export function setJudgeVerdict(toolCallId: string, verdict: JudgeVerdict): void {
  verdicts.set(toolCallId, verdict);
}

/** Retrieve the verdict for the given tool call, or undefined. */
export function getJudgeVerdict(toolCallId: string): JudgeVerdict | undefined {
  return verdicts.get(toolCallId);
}

/** Remove the verdict for the given tool call (cleanup). */
export function clearJudgeVerdict(toolCallId: string): void {
  verdicts.delete(toolCallId);
}

/** Remove all verdicts when the harness session ends. */
export function clearJudgeVerdicts(): void {
  verdicts.clear();
}
