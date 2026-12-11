import type { StructuralHandler } from "../dispatch.js";
import { shellHandlers } from "./sh.js";
import { unknownCommandHandler } from "./unknown.js";
import { wrapperHandlers } from "./wrappers.js";

/** Structural handlers model shell execution; policy decisions come from loaded DSL policies. */
export const structuralHandlers: readonly StructuralHandler[] = Object.freeze([...wrapperHandlers, ...shellHandlers]);

export const unknownStructuralHandler = unknownCommandHandler;
