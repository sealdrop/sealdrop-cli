export const EXIT_CODES = {
  OK: 0,
  GENERAL: 1,
  USAGE: 2,
  AUTHORIZATION: 3,
  NETWORK: 4,
  INTEGRITY: 5,
} as const;

export interface ErrorPayload {
  code: string;
  message: string;
  exitCode: number;
  status?: number;
}

export class CliError extends Error {
  constructor(
    public readonly code: string,
    message: string,
    public readonly exitCode: number,
    options?: { cause?: unknown },
  ) {
    super(message, options);
    this.name = new.target.name;
  }
}

export class UsageError extends CliError {
  constructor(message: string) {
    super("usage_error", message, EXIT_CODES.USAGE);
  }
}

export class AuthorizationError extends CliError {
  constructor(message: string) {
    super("authorization_timeout", message, EXIT_CODES.AUTHORIZATION);
  }
}

export class IntegrityError extends CliError {
  constructor(message: string) {
    super("integrity_error", message, EXIT_CODES.INTEGRITY);
  }
}

export function normalizeError(error: unknown): ErrorPayload {
  if (error instanceof CliError) {
    return {
      code: error.code,
      message: error.message,
      exitCode: error.exitCode,
      ...("status" in error && typeof (error as { status?: unknown }).status === "number"
        ? { status: (error as { status: number }).status }
        : {}),
    };
  }
  if (typeof error === "object" && error !== null && "usage" in error) {
    const message = error instanceof Error ? error.message : String(error);
    return { code: "usage_error", message, exitCode: EXIT_CODES.USAGE };
  }
  return {
    code: "error",
    message: error instanceof Error ? error.message : String(error),
    exitCode: EXIT_CODES.GENERAL,
  };
}

function wantsJsonError(argv: readonly string[]): boolean {
  return argv.some((arg) => arg === "--json" || arg.startsWith("--json="));
}

/** Print a human or JSON-formatted error and set process.exitCode. */
export function reportCliError(error: unknown, argv: readonly string[] = []): number {
  const payload = normalizeError(error);
  if (wantsJsonError(argv)) {
    console.log(JSON.stringify({ error: payload }));
  } else {
    console.error(`sealdrop: ${payload.message}`);
  }
  process.exitCode = payload.exitCode;
  return payload.exitCode;
}
