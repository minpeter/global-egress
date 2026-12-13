// Single-crate Cargo provider for Tegami.
//
// Keeps the exact release contract used by .github/workflows/release.yaml:
//   package name = Cargo.toml [package].name ("global-egress")
//   version      = Cargo.toml [package].version (synced with vX.Y.Z git tags)
//   publish      = git tag `vX.Y.Z` via GitTagPublishTask + github() (no crates.io publish)
//
// No TypeScript parameter properties: Node strip-only mode rejects them.

import { readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";

import { x } from "tinyexec";
import { WorkspacePackage, type TegamiPlugin } from "tegami";
import { GitTagPublishTask } from "tegami/plugins/git";

const LOCK_KEY = "cargo-root:version";

export class RootCargoPackage extends WorkspacePackage {
  readonly manager = "cargo";
  readonly path: string;
  readonly name: string;
  private versionValue: string;

  constructor(path: string, name: string, version: string) {
    super();
    this.path = path;
    this.name = name;
    this.versionValue = version;
  }

  get version(): string {
    return this.versionValue;
  }

  setVersion(version: string): void {
    this.versionValue = version;
  }
}

class RootCargoPublishTask extends GitTagPublishTask<RootCargoPackage> {}

function withV(version: string): string {
  return version.startsWith("v") ? version : `v${version}`;
}

async function readCargoMeta(cwd: string): Promise<{ name: string; version: string }> {
  const text = await readFile(join(cwd, "Cargo.toml"), "utf8");
  const pkgSection = text.split(/^\[/m).find((s) => s.startsWith("package]")) ?? text;
  const nameMatch = /^name\s*=\s*"([^"]+)"/m.exec(pkgSection);
  const verMatch = /^version\s*=\s*"([^"]+)"/m.exec(pkgSection);
  if (!nameMatch?.[1] || !verMatch?.[1]) {
    throw new Error("scripts/tegami-cargo-root: could not parse [package] name/version from Cargo.toml");
  }
  return { name: nameMatch[1], version: verMatch[1] };
}

async function writeCargoVersion(cwd: string, version: string): Promise<void> {
  const tomlPath = join(cwd, "Cargo.toml");
  const text = await readFile(tomlPath, "utf8");
  const updated = text.replace(
    /(\[package\][\s\S]*?^version\s*=\s*")([^"]+)(")/m,
    `$1${version}$3`,
  );
  if (updated !== text) {
    await writeFile(tomlPath, updated, "utf8");
  }
  const lockPath = join(cwd, "Cargo.lock");
  try {
    const lockText = await readFile(lockPath, "utf8");
    const updatedLock = lockText.replace(
      /(name = "global-egress"\nversion = ")([^"]+)(")/m,
      `$1${version}$3`,
    );
    if (updatedLock !== lockText) {
      await writeFile(lockPath, updatedLock, "utf8");
    }
  } catch {
    // Fallback if Cargo.lock is absent.
    const result = await x("cargo", ["update", "--workspace", "--offline"], {
      nodeOptions: { cwd },
    });
    if (result.exitCode !== 0) {
      const output = [result.stderr.trim(), result.stdout.trim()]
        .filter(Boolean)
        .join("\n");
      throw new Error(
        `scripts/tegami-cargo-root: cargo update --workspace --offline failed (exit ${result.exitCode ?? "unknown"})${output ? `:\n${output}` : ""}`,
      );
    }
  }
}

/** Root Cargo crate → `vX.Y.Z` tags + GitHub Release notes (no crates.io publish). */
export function rootCargoPackage(): TegamiPlugin {
  let pkg: RootCargoPackage | undefined;

  return {
    name: "root-cargo-package",
    async resolve() {
      const meta = await readCargoMeta(this.cwd);
      pkg = new RootCargoPackage(this.cwd, meta.name, meta.version);
      this.graph.add(pkg);
      if (!this.plugins.some((plugin) => plugin.name === "git")) {
        throw new Error(
          'root-cargo-package requires git (included in github() from "tegami/plugins/github").',
        );
      }
    },
    async applyDraft(draft) {
      if (!pkg) return;
      const bumped = draft.getPackageDraft(pkg.id)?.bumpVersion(pkg);
      if (bumped) {
        pkg.setVersion(bumped);
        await writeCargoVersion(this.cwd, bumped);
      }
    },
    initPublishLock({ lock, draft }) {
      if (!pkg || !draft.getPackageDraft(pkg.id)) return;
      lock.write(LOCK_KEY, { version: pkg.version });
    },
    initPublishPlan({ lock, plan }) {
      if (!pkg) return;
      const packagePlan = plan.packages.get(pkg.id);
      if (!packagePlan) return;
      if (packagePlan.updated) {
        const data = lock.read(LOCK_KEY) as { version?: string } | undefined;
        if (typeof data?.version === "string") pkg.setVersion(data.version);
      }
      packagePlan.git ??= {};
      packagePlan.git.tag = withV(pkg.version);
    },
    async publishPreflight({ pkg: candidate }) {
      if (!(candidate instanceof RootCargoPackage)) return;
      return { shouldPublish: true };
    },
    publishTasks({ plan }) {
      if (!pkg) return;
      return plan
        .getPackagesToPublish()
        .filter((p): p is RootCargoPackage => p instanceof RootCargoPackage)
        .map((p) => new RootCargoPublishTask(p));
    },
  };
}
