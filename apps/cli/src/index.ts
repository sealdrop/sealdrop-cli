import { parseArgs } from "./args.js";
import { sendCommand } from "./send.js";
import { downloadCommand } from "./download.js";
import { deleteCommand, handoffCommand } from "./other-commands.js";
import { pickFile } from "./filePicker.js";
import { upgradeCommand } from "./upgrade.js";
import { UsageError, reportCliError } from "./errors.js";
import { VERSION } from "./version.js";

const HELP = `SealDrop CLI ${VERSION}

Usage:
  sealdrop send <file> [--expires open-once|1h|today|3d|7d] [--padding standard|enhanced|maximum]
                    [--note text] [--passphrase] [--passphrase-file path|-]
                    [--access-code] [--handoff] [--qr] [--no-delete-token]
                    [--no-browser] [--auth-timeout seconds] [--auth-url-file path]
  sealdrop download <share-url> [--output path] [--force]
                    [--passphrase-file path|-] [--access-code-file path|-]
  sealdrop delete <delete-url>
  sealdrop handoff <share-url> [--qr]
  sealdrop upgrade [--check] [--force]

Global options: --server URL, --json, --help, --version
Quote URLs containing # so the shell preserves the encryption fragment.`;

export async function run(argv = process.argv.slice(2)): Promise<void> {
  const command = argv[0];
  if (!command || command === "help" || argv.includes("--help")) { console.log(HELP); return; }
  if (command === "--version" || argv.includes("--version")) { console.log(VERSION); return; }
  const args = parseArgs(argv.slice(1));
  if (command === "upgrade") {
    if (args.positionals.length > 0) throw new UsageError("upgrade does not accept positional arguments");
    await upgradeCommand(args);
    return;
  }
  let input = args.positionals[0];
  if (!input && command === "send") input = await pickFile();
  if (!input) throw new UsageError(`${command} requires an input`);
  if (args.positionals.length > 1) throw new UsageError("too many positional arguments");
  switch (command) {
    case "send": await sendCommand(input, args); break;
    case "download": await downloadCommand(input, args); break;
    case "delete": await deleteCommand(input, args); break;
    case "handoff": await handoffCommand(input, args); break;
    default: throw new UsageError(`unknown command: ${command}`);
  }
}

run().catch((error: unknown) => {
  reportCliError(error, process.argv.slice(2));
});
