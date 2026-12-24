import { parseHandoffCode } from "@sealdrop/crypto";
import { parseArgs } from "./args.js";
import { sendCommand } from "./send.js";
import { downloadCommand } from "./download.js";
import { inboxCommand, toCommand } from "./inbox.js";
import { deleteCommand, handoffCommand, limitsCommand, openCommand, plusCommand, statusCommand } from "./other-commands.js";
import { pickFile } from "./filePicker.js";
import { upgradeCommand } from "./upgrade.js";
import { UsageError, reportCliError } from "./errors.js";
import { VERSION } from "./version.js";

const HELP = `SealDrop CLI ${VERSION}

Usage:
  sealdrop send <file> [--p2p] [--expires open-once|1h|today|3d|7d] [--padding standard|enhanced|maximum]
                    [--note text] [--passphrase] [--passphrase-file path|-]
                    [--access-code] [--handoff] [--qr] [--no-delete-token]
                    [--no-browser] [--auth-timeout seconds] [--auth-url-file path]
  sealdrop download <share-url|p2p-url|handoff-code> [--output path] [--force] [--yes]
                    [--passphrase-file path|-] [--access-code-file path|-]
  sealdrop open <handoff-code> [--url-only] [--output path] [--force]
                    [--passphrase-file path|-] [--access-code-file path|-]
  sealdrop status <delete-url>
  sealdrop delete <delete-url>
  sealdrop handoff <sealdrop-url> [--qr]
  sealdrop to <inbox-url|@domain.com> <file> [--from name] [--note text] [--pin code] [--pin-file path|-]
  sealdrop inbox create <display-name> [--pin code] [--qr] [--server URL]
  sealdrop inbox <list|download|pause|resume|burn> <owner-url> [--file id] [--output dir] [--yes]
  sealdrop limits [--server URL] [--json]
  sealdrop plus <activate <token>|status|clear> [--server URL] [--json]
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
  if (command === "limits") {
    if (args.positionals.length > 0) throw new UsageError("limits does not accept positional arguments");
    await limitsCommand(args);
    return;
  }
  if (command === "plus") {
    if (args.positionals.length > 2) throw new UsageError("too many positional arguments for plus");
    await plusCommand(args.positionals[0], args.positionals[1], args);
    return;
  }
  if (command === "inbox") {
    if (args.positionals.length > 2) throw new UsageError("too many positional arguments for inbox");
    await inboxCommand(args.positionals[0], args.positionals[1], args);
    return;
  }
  if (command === "to") {
    const inboxTarget = args.positionals[0];
    if (!inboxTarget) throw new UsageError("usage: sealdrop to <inbox-url> <file>");
    if (args.positionals.length > 2) throw new UsageError("too many positional arguments for to");
    const filePath = args.positionals[1] ?? await pickFile();
    await toCommand(inboxTarget, filePath, args);
    return;
  }
  let input = args.positionals[0];
  if (!input && command === "send") input = await pickFile();
  if (!input) throw new UsageError(`${command} requires an input`);
  if (args.positionals.length > 1) {
    const joined = args.positionals.join(" ");
    if ((command === "open" || command === "download") && parseHandoffCode(joined) !== null) {
      input = joined;
    } else {
      throw new UsageError("too many positional arguments");
    }
  }
  switch (command) {
    case "send": await sendCommand(input, args); break;
    case "download": await downloadCommand(input, args); break;
    case "open": await openCommand(input, args); break;
    case "status": await statusCommand(input, args); break;
    case "delete": await deleteCommand(input, args); break;
    case "handoff": await handoffCommand(input, args); break;
    default: throw new UsageError(`unknown command: ${command}`);
  }
}

run().catch((error: unknown) => {
  reportCliError(error, process.argv.slice(2));
});
