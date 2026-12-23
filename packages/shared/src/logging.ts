const MAX_NAME_LENGTH = 100;
const MAX_MESSAGE_LENGTH = 500;

const REDACTION_PATTERNS: Array<[RegExp, string]> = [
  // Authorization header values and bearer credentials.
  [/(authorization\s*[:=]\s*)(?:bearer\s+)?[^\s,;]+/gi, "$1[redacted]"],
  [/(bearer\s+)[^\s,;]+/gi, "$1[redacted]"],
  // SealDrop's reserved future CI-token prefix.
  [/\bsdt_v1_[A-Za-z0-9_-]+\b/g, "sdt_v1_[redacted]"],
  // SealDrop Plus offline entitlement tokens.
  [/\bsdp_v1\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b/g, "sdp_v1.[redacted]"],
  // Existing credential headers if an error ever embeds them.
  [/(x-cli-(?:upload-grant|device-secret)|x-delete-token|x-app-attest-(?:key-id|assertion|challenge)|x-sealdrop-plus-token|x-storekit-transaction-jws)(\s*[:=]\s*)[^\s,;]+/gi, "$1$2[redacted]"],
  // Turnstile tokens, P2P room credentials, and TURN credentials in JSON-like or key/value diagnostics.
  [/(turnstile_token["']?\s*[:=]\s*["']?)[^"'&\s,}]+/gi, "$1[redacted]"],
  [/((?:host_token|join_token)["']?\s*[:=]\s*["']?)[^"'&\s,}]+/gi, "$1[redacted]"],
  [/(credential["']?\s*[:=]\s*["']?)[^"'&\s,}]+/gi, "$1[redacted]"],
];

function redact(value: string): string {
  return REDACTION_PATTERNS.reduce((text, [pattern, replacement]) => text.replace(pattern, replacement), value);
}

export interface SafeErrorLog {
  name: string;
  message: string;
}

/**
 * Produce a fixed, credential-redacted summary suitable for logs.
 * Never returns raw error objects, causes, stacks, or arbitrary enumerable properties
 * such as request headers or response objects.
 */
export function safeErrorForLog(error: unknown): SafeErrorLog {
  if (!(error instanceof Error)) {
    return { name: "UnknownError", message: "non-error value" };
  }
  return {
    name: redact(error.name || "Error").slice(0, MAX_NAME_LENGTH),
    message: redact(error.message || "").slice(0, MAX_MESSAGE_LENGTH),
  };
}
