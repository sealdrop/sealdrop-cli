import { encode } from "uqr";

export function terminalQr(text: string): string {
  const qr = encode(text, { ecc: "M", border: 2 });
  const size = qr.size;
  const data = qr.data;
  const lines: string[] = [];

  function isDark(x: number, y: number): boolean {
    return Boolean(data[y]?.[x]);
  }

  // A terminal cell is roughly twice as tall as it is wide. One half-block
  // therefore represents two QR rows while keeping the symbol square.
  for (let y = 0; y < size; y += 2) {
    let line = "";
    for (let x = 0; x < size; x++) {
      const top = isDark(x, y);
      const bottom = isDark(x, y + 1);
      line += top ? (bottom ? "█" : "▀") : (bottom ? "▄" : " ");
    }
    // Black foreground modules on a white quiet-zone background, independent
    // of whether the user's terminal theme itself is light or dark.
    lines.push(`\u001b[30;107m${line}\u001b[0m`);
  }
  return lines.join("\n");
}
