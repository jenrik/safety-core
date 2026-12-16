import { test } from "node:test";
import { expect } from "./helpers/test-expect.ts";
import { createConnection, type Socket } from "node:net";
import { create, fromBinary, toBinary } from "@bufbuild/protobuf";
import { ClientHelloSchema, ServerHello_Failure, ServerHelloSchema } from "../src/prompt/gen/prompt_handshake_pb.ts";
import {
  createPermissionPromptRelay,
  createPermissionPromptServer,
  forwardPermissionPrompt,
  SAFETY_CORE_PROMPT_ROOT_PID,
  SAFETY_CORE_PROMPT_SOCKET,
} from "../src/prompt.ts";

test("permission prompt server forwards an exact request and decision over its Unix socket", async () => {
  const requests: Array<{ title: string; message: string }> = [];
  const server = await createPermissionPromptServer(async (request) => {
    requests.push(request);
    return true;
  });
  try {
    await expect(
      forwardPermissionPrompt(
        { title: "Safety permission required", message: "nested command\nAllow it once?" },
        { socketPath: server.path },
      ),
    ).resolves.toBe(true);
    expect(requests).toEqual([{ title: "Safety permission required", message: "nested command\nAllow it once?" }]);
  } finally {
    await server.close();
  }
});

test("permission prompt forwarding falls back only when no root endpoint is available", async () => {
  await expect(
    forwardPermissionPrompt({ title: "title", message: "message" }, { environment: {} }),
  ).resolves.toBeUndefined();
  await expect(
    forwardPermissionPrompt(
      { title: "title", message: "message" },
      { environment: { [SAFETY_CORE_PROMPT_SOCKET]: "/tmp/safety-core-no-such-prompt.sock" }, timeoutMs: 100 },
    ),
  ).resolves.toBeUndefined();
});

test("permission prompt server rejects an incompatible protobuf handshake before invoking the TUI", async () => {
  let prompts = 0;
  const server = await createPermissionPromptServer(async () => {
    prompts++;
    return true;
  });
  try {
    const socket = createConnection({ path: server.path });
    await new Promise<void>((resolve, reject) => {
      socket.once("connect", resolve);
      socket.once("error", reject);
    });
    socket.write(
      frame(toBinary(ClientHelloSchema, create(ClientHelloSchema, { protocolId: "wrong", supportedVersions: [1] }))),
    );
    const hello = fromBinary(ServerHelloSchema, await readFrame(socket));
    expect(hello.selectedVersion).toBe(0);
    expect(hello.failure).toBe(ServerHello_Failure.NO_COMMON_VERSION);
    expect(prompts).toBe(0);
    socket.destroy();
  } finally {
    await server.close();
  }
});

test("property: prompt protocol preserves each generated request and its decision across 1,024 calls", async () => {
  const received: Array<{ title: string; message: string }> = [];
  const server = await createPermissionPromptServer(async (request) => {
    received.push(request);
    return (request.title.length + request.message.length) % 2 === 0;
  });
  try {
    for (let seed = 0; seed < 1_024; seed++) {
      const request = {
        title: `Nested harness ${seed}`,
        message: `permission ${"x".repeat(seed % 73)}\ncommand-${seed}`,
      };
      expect(await forwardPermissionPrompt(request, { socketPath: server.path }), `seed ${seed}`).toBe(
        (request.title.length + request.message.length) % 2 === 0,
      );
    }
    expect(received).toHaveLength(1_024);
    for (let seed = 0; seed < received.length; seed++) {
      expect(received[seed], `seed ${seed}`).toEqual({
        title: `Nested harness ${seed}`,
        message: `permission ${"x".repeat(seed % 73)}\ncommand-${seed}`,
      });
    }
  } finally {
    await server.close();
  }
});

test("a relay serves the root endpoint when the environment inherits none", async () => {
  const environment: Record<string, string | undefined> = {};
  const relay = await createPermissionPromptRelay({
    environment,
    prompt: async (request) => request.title === "allowed",
  });
  try {
    expect(relay.role).toBe("server");
    expect(environment[SAFETY_CORE_PROMPT_SOCKET]).toBeDefined();
    expect(environment[SAFETY_CORE_PROMPT_ROOT_PID]).toBe(String(process.pid));
    // The root never prompts itself through its own socket.
    await expect(relay.forward({ title: "allowed", message: "root" })).resolves.toBeUndefined();
    // A nested harness inherits the socket without the root process marker.
    const nested = { [SAFETY_CORE_PROMPT_SOCKET]: environment[SAFETY_CORE_PROMPT_SOCKET] };
    await expect(
      forwardPermissionPrompt({ title: "allowed", message: "nested" }, { environment: nested }),
    ).resolves.toBe(true);
    await expect(
      forwardPermissionPrompt({ title: "denied", message: "nested" }, { environment: nested }),
    ).resolves.toBe(false);
  } finally {
    await relay.close();
  }
  expect(environment[SAFETY_CORE_PROMPT_SOCKET]).toBeUndefined();
  expect(environment[SAFETY_CORE_PROMPT_ROOT_PID]).toBeUndefined();
});

test("a relay with an inherited endpoint becomes a client and never opens its own socket", async () => {
  const root = await createPermissionPromptServer(async () => true);
  const environment: Record<string, string | undefined> = {
    [SAFETY_CORE_PROMPT_SOCKET]: root.path,
    [SAFETY_CORE_PROMPT_ROOT_PID]: "root-process",
  };
  try {
    const relay = await createPermissionPromptRelay({
      environment,
      prompt: async () => false,
    });
    expect(relay.role).toBe("client");
    expect(environment[SAFETY_CORE_PROMPT_SOCKET]).toBe(root.path);
    await expect(relay.forward({ title: "title", message: "message" })).resolves.toBe(true);
  } finally {
    await root.close();
  }
});

test("a harness without permission dialogs can disable the server and still forward", async () => {
  const disabled = await createPermissionPromptRelay({ environment: {}, disableServer: true });
  expect(disabled.role).toBe("disabled");
  await expect(disabled.forward({ title: "title", message: "message" })).resolves.toBeUndefined();
  await disabled.close();

  const root = await createPermissionPromptServer(async () => false);
  const environment: Record<string, string | undefined> = { [SAFETY_CORE_PROMPT_SOCKET]: root.path };
  try {
    const client = await createPermissionPromptRelay({ environment, disableServer: true });
    expect(client.role).toBe("client");
    expect(environment[SAFETY_CORE_PROMPT_SOCKET]).toBe(root.path);
    await expect(client.forward({ title: "title", message: "message" })).resolves.toBe(false);
  } finally {
    await root.close();
  }
});

test("the role can be forced and a contradictory request is rejected", async () => {
  const asClient = await createPermissionPromptRelay({ environment: {}, role: "client" });
  expect(asClient.role).toBe("disabled");
  await asClient.close();

  const environment: Record<string, string | undefined> = {};
  const asServer = await createPermissionPromptRelay({
    environment,
    role: "server",
    prompt: async () => true,
  });
  try {
    expect(asServer.role).toBe("server");
    expect(environment[SAFETY_CORE_PROMPT_SOCKET]).toBeDefined();
  } finally {
    await asServer.close();
  }

  await expect(
    createPermissionPromptRelay({ environment: {}, role: "server", disableServer: true, prompt: async () => true }),
  ).rejects.toThrow();
  // A forced server role without a renderer cannot answer for descendants.
  await expect(createPermissionPromptRelay({ environment: {}, role: "server" })).rejects.toThrow();
  const promptless = await createPermissionPromptRelay({ environment: { [SAFETY_CORE_PROMPT_SOCKET]: "/run/x.sock" } });
  expect(promptless.role).toBe("client");
  await promptless.close();
});

test("property: 1,024 environment, role, and dialog combinations select one relay role", async () => {
  const inherited = await createPermissionPromptServer(async () => true);
  try {
    for (let seed = 0; seed < 1_024; seed++) {
      const hasEndpoint = seed % 2 === 0;
      const hasPrompt = seed % 4 < 2;
      const disableServer = seed % 8 >= 4;
      const role = seed % 16 >= 8 ? (seed % 32 >= 16 ? "server" : "client") : undefined;
      const environment: Record<string, string | undefined> = hasEndpoint
        ? { [SAFETY_CORE_PROMPT_SOCKET]: inherited.path, [SAFETY_CORE_PROMPT_ROOT_PID]: "root-process" }
        : {};
      const before = environment[SAFETY_CORE_PROMPT_SOCKET];

      if (role === "server" && (disableServer || !hasPrompt)) {
        await expect(
          createPermissionPromptRelay({
            environment,
            role,
            disableServer,
            ...(hasPrompt ? { prompt: async () => true } : {}),
          }),
          `seed ${seed}`,
        ).rejects.toThrow();
        continue;
      }
      const relay = await createPermissionPromptRelay({
        environment,
        ...(role === undefined ? {} : { role }),
        disableServer,
        ...(hasPrompt ? { prompt: async () => true } : {}),
      });
      const expectedRole =
        !disableServer && hasPrompt && role !== "client" && (role === "server" || !hasEndpoint)
          ? "server"
          : hasEndpoint
            ? "client"
            : "disabled";
      expect(relay.role, `seed ${seed}`).toBe(expectedRole);
      if (expectedRole === "server") {
        expect(environment[SAFETY_CORE_PROMPT_SOCKET], `seed ${seed}`).not.toBe(before);
        await relay.close();
        expect(environment[SAFETY_CORE_PROMPT_SOCKET], `seed ${seed}`).toBeUndefined();
      } else {
        expect(environment[SAFETY_CORE_PROMPT_SOCKET], `seed ${seed}`).toBe(before);
        await relay.close();
      }
    }
  } finally {
    await inherited.close();
  }
});

function frame(bytes: Uint8Array): Buffer {
  const header = Buffer.alloc(4);
  header.writeUInt32BE(bytes.byteLength);
  return Buffer.concat([header, bytes]);
}

async function readFrame(socket: Socket): Promise<Buffer> {
  let pending = Buffer.alloc(0);
  for await (const chunk of socket) {
    pending = Buffer.concat([pending, chunk]);
    if (pending.length < 4) {
      continue;
    }
    const length = pending.readUInt32BE(0);
    if (pending.length >= length + 4) {
      return pending.subarray(4, length + 4);
    }
  }
  throw new Error("prompt server closed before responding");
}
