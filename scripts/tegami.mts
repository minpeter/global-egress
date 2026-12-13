// Release manager for global-egress (Rust v2).
//
// Tegami: changelogs, semver, Cargo.toml version bumps, vX.Y.Z tags, GitHub Release notes.
// CI after a tag: release binaries + multi-arch GHCR (.github/workflows/release.yaml).

import { tegami } from "tegami";
import { runCli } from "tegami/cli";
import { github } from "tegami/plugins/github";

import { rootCargoPackage } from "./tegami-cargo-root.mts";

const repo =
  process.env.GITHUB_REPOSITORY ?? "minpeter/global-egress";

const paper = tegami({
  ignore: ["global-egress-release-tools"],
  plugins: [
    rootCargoPackage(),
    ...github({
      repo,
      versionPr: {
        base: "main",
      },
    }),
  ],
});

await runCli(paper);
