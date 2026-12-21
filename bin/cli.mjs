#!/usr/bin/env node
import { spawnSync } from "node:child_process";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const pkgRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const res = spawnSync(process.env.PYTHON || "python3", ["-m", "skillchk.cli", ...process.argv.slice(2)], {
  stdio: "inherit",
  env: { ...process.env, PYTHONPATH: pkgRoot + (process.env.PYTHONPATH ? `:${process.env.PYTHONPATH}` : "") },
});
process.exit(res.status ?? 1);
