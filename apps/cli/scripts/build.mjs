#!/usr/bin/env node
import * as esbuild from "esbuild";
import { chmodSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const cliDir = dirname(dirname(fileURLToPath(import.meta.url)));
const outfile = join(cliDir, "dist/index.js");

await esbuild.build({
  entryPoints: [join(cliDir, "src/index.ts")],
  bundle: true,
  platform: "node",
  format: "esm",
  target: "node22",
  outfile,
  banner: {
    js: "#!/usr/bin/env node\nimport { createRequire as __sdCreateRequire } from 'node:module'; const require = __sdCreateRequire(import.meta.url);",
  },
});

chmodSync(outfile, 0o755);
