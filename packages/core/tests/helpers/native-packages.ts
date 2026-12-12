import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";

/** Repository root, shared by the native package tests. */
export const repositoryRoot = resolve(import.meta.dir, "../../../..");

const packedTarballs = new Map<string, string>();
const generatedArtifacts: string[] = [];

/** Run a command and return its standard output, failing on a non-zero exit. */
export function run(
  command: string,
  args: readonly string[],
  cwd: string,
  options: { readonly env?: NodeJS.ProcessEnv; readonly input?: string } = {},
): string {
  const result = spawnSync(command, args, { cwd, encoding: "utf8", ...options });
  if (result.status !== 0) {
    throw new Error(`${command} ${args.join(" ")} failed:\n${result.stderr || result.stdout}`);
  }
  return result.stdout;
}

/**
 * Pack a workspace package once per test run. Tarballs land beside the package
 * so `npm pack` resolves the repository's lockfile and build tooling.
 */
export function packPackage(packageName: string): string {
  const existing = packedTarballs.get(packageName);
  if (existing) {
    return existing;
  }
  const directory = join(repositoryRoot, "packages", packageName);
  const output = run("npm", ["pack", "--json"], directory);
  const filename = JSON.parse(output)[0]?.filename;
  if (typeof filename !== "string") {
    throw new Error(`npm pack did not produce ${packageName}`);
  }
  const tarball = join(directory, filename);
  packedTarballs.set(packageName, tarball);
  return tarball;
}

/** Remove every tarball this module created; register it from `afterAll`. */
export function cleanupPackedPackages(): void {
  for (const tarball of [...packedTarballs.values(), ...generatedArtifacts]) {
    rmSync(tarball, { force: true });
  }
  packedTarballs.clear();
  generatedArtifacts.length = 0;
}

/** A workspace package as a registry entry, with the dependencies it declares. */
export function workspaceRegistryPackage(packageName: string): RegistryPackage {
  const manifest = JSON.parse(readFileSync(join(repositoryRoot, "packages", packageName, "package.json"), "utf8"));
  return {
    tarball: packPackage(packageName),
    version: manifest.version,
    dependencies: manifest.dependencies ?? {},
  };
}

/** Pack an installed dependency so a local registry can serve it offline. */
export function installedPackage(packageName: string): RegistryPackage {
  const directory = join(repositoryRoot, "node_modules", ...packageName.split("/"));
  const manifest = JSON.parse(readFileSync(join(directory, "package.json"), "utf8"));
  return {
    tarball: packDirectory(directory, `${packageName.replace("@", "").replace("/", "-")}-installed`),
    version: manifest.version,
    ...(manifest.dependencies === undefined ? {} : { dependencies: manifest.dependencies }),
  };
}

/**
 * A dependency that is resolved but never installed, such as a package's
 * development-only host modules, only needs a manifest. A trivial tarball
 * keeps the packument valid if a package manager decides to fetch it.
 */
export function stubPackage(packageName: string, version: string): RegistryPackage {
  const directory = mkdtempSync(join(tmpdir(), "safety-core-registry-stub-"));
  const packageDirectory = join(directory, "package");
  mkdirSync(packageDirectory, { recursive: true });
  writeFileSync(
    join(packageDirectory, "package.json"),
    JSON.stringify({ name: packageName, version, type: "module", main: "index.js" }),
  );
  writeFileSync(join(packageDirectory, "index.js"), "export {};\n");
  const tarball = packDirectory(packageDirectory, `stub-${tarballBasename(packageName)}-${version}`);
  rmSync(directory, { recursive: true, force: true });
  return { tarball, version };
}

function packDirectory(directory: string, name: string): string {
  const outputDirectory = mkdtempSync(join(tmpdir(), "safety-core-registry-pack-"));
  const output = run(
    "npm",
    ["pack", "--json", "--ignore-scripts", "--pack-destination", outputDirectory, directory],
    outputDirectory,
  );
  const filename = JSON.parse(output)[0]?.filename;
  if (typeof filename !== "string") {
    throw new Error(`npm pack did not produce ${name}`);
  }
  const tarball = join(outputDirectory, filename);
  generatedArtifacts.push(tarball);
  return tarball;
}

export interface RegistryPackage {
  readonly tarball: string;
  readonly version?: string;
  readonly dependencies?: Readonly<Record<string, string>>;
}

export interface NativeServer {
  /** Base URL serving both the npm registry and the Git repositories. */
  readonly url: string;
  /** URL for a bare repository published under `git/<relativePath>`. */
  gitUrl(relativePath: string): string;
  stop(): void;
}

/**
 * A single local HTTP origin that answers like an npm registry and serves bare
 * Git repositories over the dumb HTTP protocol. It serves the packed engine,
 * its runtime dependencies, and stub manifests for host modules, so Git
 * installs stay offline.
 */
export function startNativeServer(options: {
  readonly packages: Readonly<Record<string, RegistryPackage>>;
  readonly gitRoot: string;
}): NativeServer {
  const server: ReturnType<typeof Bun.serve> = Bun.serve({
    port: 0,
    fetch(request): Response {
      const url = new URL(request.url);
      const path = decodeURIComponent(url.pathname).replace(/^\//, "");
      if (path.startsWith("tarballs/")) {
        const packageName = Object.keys(options.packages).find(
          (name) => `${tarballBasename(name)}.tgz` === path.slice("tarballs/".length),
        );
        if (!packageName) {
          return new Response("not found", { status: 404 });
        }
        return new Response(readFileSync(options.packages[packageName]!.tarball));
      }
      if (path.startsWith("git/")) {
        return serveGitFile(options.gitRoot, path.slice("git/".length));
      }
      const pkg = options.packages[path];
      if (!pkg) {
        return new Response(`not found: ${path}`, { status: 404 });
      }
      const bytes = readFileSync(pkg.tarball);
      const version = pkg.version ?? "0.0.0";
      return Response.json({
        _id: path,
        name: path,
        "dist-tags": { latest: version },
        versions: {
          [version]: {
            name: path,
            version,
            ...(pkg.dependencies === undefined ? {} : { dependencies: pkg.dependencies }),
            dist: {
              tarball: `${origin()}/tarballs/${tarballBasename(path)}.tgz`,
              shasum: new Bun.CryptoHasher("sha1").update(bytes).digest("hex"),
              integrity: `sha512-${new Bun.CryptoHasher("sha512").update(bytes).digest("base64")}`,
            },
          },
        },
      });
    },
  });
  function origin(): string {
    const port = server.port;
    if (port === undefined) {
      throw new Error("native test server stopped before binding a port");
    }
    return `http://127.0.0.1:${port}`;
  }
  return {
    url: origin(),
    gitUrl: (relativePath) => `${origin()}/git/${relativePath}`,
    stop: () => server.stop(true),
  };
}

function tarballBasename(packageName: string): string {
  return packageName.replace("@", "").replace("/", "-");
}

function serveGitFile(gitRoot: string, relativePath: string): Response {
  const root = resolve(gitRoot);
  const candidate = resolve(root, relativePath);
  if (candidate !== root && !candidate.startsWith(`${root}/`)) {
    return new Response("forbidden", { status: 403 });
  }
  if (!existsSync(candidate) || statSync(candidate).isDirectory()) {
    return new Response("not found", { status: 404 });
  }
  return new Response(readFileSync(candidate));
}

/**
 * Materialize a package directory as a standalone Git repository the way a
 * split distribution repository looks: tracked package files only, no build
 * output and no `node_modules`. The bare clone is published under
 * `gitRoot/<servedName>` for the dumb HTTP server to serve.
 */
export function publishPackageRepository(options: {
  readonly packageName: string;
  readonly gitRoot: string;
  readonly servedName: string;
  readonly workRoot: string;
}): void {
  const checkout = join(options.workRoot, options.servedName);
  mkdirSync(checkout, { recursive: true });
  const prefix = `packages/${options.packageName}/`;
  const tracked = run("git", ["-C", repositoryRoot, "ls-files", `packages/${options.packageName}`], repositoryRoot)
    .trim()
    .split("\n")
    .filter((file) => file.length > 0);
  for (const file of tracked) {
    const target = join(checkout, file.slice(prefix.length));
    mkdirSync(dirname(target), { recursive: true });
    writeFileSync(target, readFileSync(join(repositoryRoot, file)));
  }
  run("git", ["-C", checkout, "init", "-q", "-b", "main"], checkout);
  run("git", ["-C", checkout, "add", "-A"], checkout);
  run(
    "git",
    [
      "-C",
      checkout,
      "-c",
      "user.email=packages@example.invalid",
      "-c",
      "user.name=package-test",
      "commit",
      "-qm",
      "fixture",
    ],
    checkout,
  );
  const bare = join(options.gitRoot, options.servedName);
  mkdirSync(dirname(bare), { recursive: true });
  run("git", ["clone", "-q", "--bare", checkout, bare], options.workRoot);
  run("git", ["-C", bare, "update-server-info"], bare);
}

/** Host modules that Pi injects; stubs let the extension module load in tests. */
export function writePiHostStubs(installation: string): void {
  writeModule(
    installation,
    "@earendil-works/pi-coding-agent",
    `
    export const createBashTool = () => ({ execute() {} });
    export const getSettingsListTheme = () => ({});
  `,
  );
  writeModule(
    installation,
    "@earendil-works/pi-tui",
    `
    export class Container { addChild() {} render() { return []; } invalidate() {} }
    export class SettingsList { constructor() {} handleInput() {} }
    export class Text {}
  `,
  );
  writeModule(
    installation,
    "typebox",
    `
    export const Type = { Object: (value) => value, String: () => ({}), Optional: (value) => value, Number: () => ({}) };
  `,
  );
}

export function writeModule(installation: string, name: string, source: string): void {
  const directory = join(installation, "node_modules", ...name.split("/"));
  mkdirSync(directory, { recursive: true });
  writeFileSync(join(directory, "package.json"), JSON.stringify({ name, type: "module", exports: "./index.js" }));
  writeFileSync(join(directory, "index.js"), source);
}

/**
 * Async variant of `run`. Tests that host a local server must not block the
 * event loop while the child process talks to it.
 */
export async function runAsync(
  command: string,
  args: readonly string[],
  cwd: string,
  options: { readonly env?: NodeJS.ProcessEnv } = {},
): Promise<string> {
  const process_ = Bun.spawn([command, ...args], {
    cwd,
    env: { ...process.env, ...options.env },
    stdin: "ignore",
    stdout: "pipe",
    stderr: "pipe",
  });
  const [stdout, stderr, exitCode] = await Promise.all([
    new Response(process_.stdout).text(),
    new Response(process_.stderr).text(),
    process_.exited,
  ]);
  if (exitCode !== 0) {
    throw new Error(`${command} ${args.join(" ")} failed:\n${stderr || stdout}`);
  }
  return stdout;
}
