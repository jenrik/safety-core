import type { CommandHandler } from "../dispatch.js";

export const dotExecutionHandler = Object.freeze<CommandHandler>({
  name: ".",
  handle(_cursor, context) {
    return context.continueWithOpaque("source-file-execution", undefined, {
      isolate: false,
      route: "source",
      processEffect: "none",
    });
  },
});
