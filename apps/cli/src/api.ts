import {
  MAX_FILE_SIZE_BYTES,
  type CliConfigResponse,
  type CliUploadGrantResponse,
  type InboxCreateResponse,
  type InboxDomainResolveResponse,
  type InboxFileInitResponse,
  type InboxOwnerFilesResponse,
  type InboxPatchResponse,
  type InboxPublicInfoResponse,
  type P2PRoomInitResponse,
  type PlusStatusResponse,
  type PublicLimitsResponse,
  type SendFileStatusResponse,
  type SendMetadataResponse,
  type UploadStatusResponse,
} from "@sealdrop/shared";
import { CliError, EXIT_CODES } from "./errors.js";

export class ApiError extends CliError {
  public readonly serverError?: string;
  public readonly retryAfterSeconds?: number;
  constructor(
    public readonly status: number,
    message: string,
    options?: { serverError?: string; retryAfterSeconds?: number },
  ) {
    super("api_error", message, EXIT_CODES.NETWORK);
    if (options?.serverError !== undefined) this.serverError = options.serverError;
    if (options?.retryAfterSeconds !== undefined) this.retryAfterSeconds = options.retryAfterSeconds;
  }
}

export function formatRetryWait(seconds: number): string {
  const safe = Math.max(1, Math.ceil(seconds));
  if (safe < 60) return `${safe}s`;
  const hours = Math.floor(safe / 3600);
  const minutes = Math.ceil((safe % 3600) / 60);
  if (hours > 0) return minutes > 0 ? `${hours}h ${minutes}m` : `${hours}h`;
  return `${Math.ceil(safe / 60)}m`;
}

function parseRetryAfterSeconds(response: Response): number | undefined {
  const raw = response.headers.get("retry-after")?.trim();
  if (!raw || !/^\d+$/.test(raw)) return undefined;
  const parsed = Number(raw);
  return Number.isSafeInteger(parsed) && parsed > 0 ? parsed : undefined;
}

export async function buildApiError(response: Response, fallbackMessage: string): Promise<ApiError> {
  const payload = await response.json().catch(() => null) as { error?: unknown } | null;
  const serverError = typeof payload?.error === "string" ? payload.error : undefined;
  const retryAfterSeconds = parseRetryAfterSeconds(response);
  let message = fallbackMessage;
  if (response.status === 413 && serverError === "file_too_large_free_tier") {
    message = "file exceeds this server's 2 GB free upload limit (10 GB/day). Need up to 25 GB? See https://sealdrop.io/apps or use --server with a self-hosted instance.";
  } else if (response.status === 413) {
    message = "file exceeds this server's maximum upload size limit";
  } else if (response.status === 429 && serverError === "rate_limit_exceeded") {
    message = retryAfterSeconds !== undefined
      ? `upload rate limit reached; try again in ${formatRetryWait(retryAfterSeconds)}`
      : "upload rate limit reached; please try again later";
  } else if (response.status === 503 && serverError === "storage_capacity_reached") {
    message = "server temporary storage capacity reached; please try again shortly";
  } else if (serverError === "pin_required") {
    message = "this inbox requires an upload PIN (--pin or --pin-file)";
  } else if (serverError === "invalid_pin") {
    message = "incorrect upload PIN";
  } else if (serverError === "too_many_pin_attempts") {
    message = retryAfterSeconds !== undefined
      ? `too many incorrect PIN attempts; try again in ${formatRetryWait(retryAfterSeconds)}`
      : "too many incorrect PIN attempts; please wait 15 minutes";
  } else if (serverError === "inbox_paused") {
    message = "this Personal Sealed Inbox is paused by its owner";
  } else if (serverError === "inbox_inactive") {
    message = "this Personal Sealed Inbox was automatically paused due to inactivity";
  } else if (serverError === "inbox_full") {
    message = "this Personal Sealed Inbox is temporarily full";
  } else if (response.status === 403 && serverError === "forbidden") {
    message = "invalid owner token";
  }
  return new ApiError(response.status, message, {
    ...(serverError !== undefined ? { serverError } : {}),
    ...(retryAfterSeconds !== undefined ? { retryAfterSeconds } : {}),
  });
}

export class ApiClient {
  readonly origin: string;
  private readonly plusToken?: string;
  constructor(server: string, plusToken?: string) {
    this.origin = new URL(server).origin;
    if (plusToken?.trim()) this.plusToken = plusToken.trim();
  }

  private plusHeaders(overrideToken?: string): Record<string, string> {
    const token = (overrideToken ?? this.plusToken)?.trim();
    return token ? { "X-SealDrop-Plus-Token": token } : {};
  }

  private async request(path: string, init?: RequestInit): Promise<Response> {
    try {
      return await fetch(`${this.origin}${path}`, init);
    } catch (error) {
      const detail = error instanceof Error ? error.message : String(error);
      throw new CliError("network_error", `network request failed: ${detail}`, EXIT_CODES.NETWORK, { cause: error });
    }
  }

  private async json<T>(path: string, init?: RequestInit): Promise<T> {
    const response = await this.request(path, init);
    if (!response.ok) throw await buildApiError(response, `SealDrop API returned ${response.status}`);
    return response.json() as Promise<T>;
  }

  async config(): Promise<CliConfigResponse> {
    try { return await this.json("/api/cli/config", { headers: this.plusHeaders() }); }
    catch (error) {
      if (error instanceof ApiError && error.status === 404) return { upload_authorization_required: false, verification_url: "" };
      throw error;
    }
  }

  plusStatus(overrideToken?: string): Promise<PlusStatusResponse> {
    return this.json("/api/plus/status", { headers: this.plusHeaders(overrideToken) });
  }

  async limits(): Promise<PublicLimitsResponse> {
    try { return await this.json("/api/limits"); }
    catch (error) {
      if (error instanceof ApiError && error.status === 404) {
        return {
          free_max_file_size_bytes: MAX_FILE_SIZE_BYTES,
          free_daily_upload_bytes: null,
          free_hourly_upload_count: null,
          plus_max_file_size_bytes: null,
          plus_daily_upload_bytes: null,
          plus_hourly_upload_count: null,
          max_active_storage_bytes: null,
          hard_max_file_size_bytes: MAX_FILE_SIZE_BYTES,
        };
      }
      throw error;
    }
  }

  authorizeStatus(requestNonce: string, deviceSecret: string): Promise<CliUploadGrantResponse | { status: "pending" }> {
    return this.json(`/api/cli/upload-authorizations/status?request_nonce=${encodeURIComponent(requestNonce)}`, {
      headers: { "X-CLI-Device-Secret": deviceSecret },
    });
  }

  sendInit(body: unknown, grant?: { id: string; secret: string }): Promise<{ file_id: string; expires_at: string; delete_token?: string }> {
    return this.json("/api/send/init", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...this.plusHeaders(),
        ...(grant ? { "X-CLI-Upload-Grant": grant.id, "X-CLI-Device-Secret": grant.secret } : {}),
      },
      body: JSON.stringify(body),
    });
  }

  createP2PRoom(body: { join_token_hash: string }, grant?: { id: string; secret: string }): Promise<P2PRoomInitResponse> {
    return this.json("/api/p2p/rooms", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...this.plusHeaders(),
        ...(grant ? { "X-CLI-Upload-Grant": grant.id, "X-CLI-Device-Secret": grant.secret } : {}),
      },
      body: JSON.stringify(body),
    });
  }

  async uploadPart(fileId: string, part: number, data: Uint8Array): Promise<void> {
    const body = data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength) as ArrayBuffer;
    const response = await this.request(`/api/send/${encodeURIComponent(fileId)}/part/${part}`, {
      method: "PUT", headers: { "Content-Type": "application/octet-stream" }, body: new Blob([body]),
    });
    if (!response.ok) throw await buildApiError(response, `part ${part} upload failed (${response.status})`);
  }

  async complete(fileId: string): Promise<void> {
    const response = await this.request(`/api/send/${encodeURIComponent(fileId)}/complete`, { method: "PUT" });
    if (!response.ok) throw await buildApiError(response, `upload completion failed (${response.status})`);
  }

  uploadStatus(fileId: string): Promise<UploadStatusResponse> { return this.json(`/api/send/${encodeURIComponent(fileId)}/upload-status`); }
  metadata(fileId: string): Promise<SendMetadataResponse> { return this.json(`/api/send/${encodeURIComponent(fileId)}/metadata`); }

  async blob(fileId: string): Promise<ReadableStream<Uint8Array>> {
    const response = await this.request(`/api/send/${encodeURIComponent(fileId)}/blob`);
    if (!response.ok || !response.body) throw await buildApiError(response, `download failed (${response.status})`);
    return response.body;
  }

  async status(fileId: string, token: string): Promise<SendFileStatusResponse> {
    const response = await this.request(`/api/send/${encodeURIComponent(fileId)}/status`, {
      method: "GET", headers: { "X-Delete-Token": token },
    });
    if (!response.ok) throw await buildApiError(response, `status check failed (${response.status})`);
    return response.json() as Promise<SendFileStatusResponse>;
  }

  async delete(fileId: string, token: string): Promise<void> {
    const response = await this.request(`/api/send/${encodeURIComponent(fileId)}`, {
      method: "DELETE", headers: { "X-Delete-Token": token },
    });
    if (!response.ok) throw await buildApiError(response, `delete failed (${response.status})`);
  }

  createOpenLink(body: unknown): Promise<{ handoff_id: string; expires_at: string }> {
    return this.json("/api/open-links", {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
    });
  }

  getOpenLink(id: string): Promise<{
    encrypted_payload: string;
    payload_iv: string;
    kdf_salt: string;
    kdf_iterations: number;
    expires_at: string;
  }> {
    return this.json(`/api/open-links/${encodeURIComponent(id)}`);
  }

  async consumeOpenLink(id: string): Promise<void> {
    const response = await this.request(`/api/open-links/${encodeURIComponent(id)}/consume`, {
      method: "POST",
    });
    if (!response.ok) throw await buildApiError(response, `handoff consume failed (${response.status})`);
  }

  // ─── Personal Sealed Inbox ───────────────────────────────────────────────

  inboxCreate(body: unknown, grant?: { id: string; secret: string }): Promise<InboxCreateResponse> {
    return this.json("/api/inbox/create", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...this.plusHeaders(),
        ...(grant ? { "X-CLI-Upload-Grant": grant.id, "X-CLI-Device-Secret": grant.secret } : {}),
      },
      body: JSON.stringify(body),
    });
  }

  inboxPublicInfo(inboxId: string): Promise<InboxPublicInfoResponse> {
    return this.json(`/api/inbox/${encodeURIComponent(inboxId)}`);
  }

  inboxResolveDomain(domain: string): Promise<InboxDomainResolveResponse> {
    return this.json(`/api/inbox/resolve-domain?domain=${encodeURIComponent(domain)}`);
  }

  inboxFileInit(
    inboxId: string,
    body: unknown,
    options?: { pin?: string; grant?: { id: string; secret: string } },
  ): Promise<InboxFileInitResponse> {
    const headers: Record<string, string> = {
      "Content-Type": "application/json",
      ...this.plusHeaders(),
      ...(options?.pin?.trim() ? { "X-Inbox-Pin": options.pin.trim() } : {}),
      ...(options?.grant ? { "X-CLI-Upload-Grant": options.grant.id, "X-CLI-Device-Secret": options.grant.secret } : {}),
    };
    return this.json(`/api/inbox/${encodeURIComponent(inboxId)}/files/init`, {
      method: "POST",
      headers,
      body: JSON.stringify(body),
    });
  }

  inboxUploadStatus(inboxId: string, fileId: string): Promise<UploadStatusResponse> {
    return this.json(`/api/inbox/${encodeURIComponent(inboxId)}/files/${encodeURIComponent(fileId)}/upload-status`);
  }

  async uploadInboxPart(inboxId: string, fileId: string, part: number, data: Uint8Array): Promise<void> {
    const body = data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength) as ArrayBuffer;
    const response = await this.request(
      `/api/inbox/${encodeURIComponent(inboxId)}/files/${encodeURIComponent(fileId)}/part/${part}`,
      { method: "PUT", headers: { "Content-Type": "application/octet-stream" }, body: new Blob([body]) },
    );
    if (!response.ok) throw await buildApiError(response, `inbox part ${part} upload failed (${response.status})`);
  }

  async inboxComplete(inboxId: string, fileId: string): Promise<void> {
    const response = await this.request(
      `/api/inbox/${encodeURIComponent(inboxId)}/files/${encodeURIComponent(fileId)}/complete`,
      { method: "PUT" },
    );
    if (!response.ok) throw await buildApiError(response, `inbox upload completion failed (${response.status})`);
  }

  inboxOwnerFiles(inboxId: string, ownerToken: string): Promise<InboxOwnerFilesResponse> {
    return this.json(`/api/inbox/${encodeURIComponent(inboxId)}/owner/files`, {
      headers: { "X-Inbox-Owner-Token": ownerToken },
    });
  }

  async inboxOwnerBlob(inboxId: string, fileId: string, ownerToken: string): Promise<ReadableStream<Uint8Array>> {
    const response = await this.request(
      `/api/inbox/${encodeURIComponent(inboxId)}/owner/files/${encodeURIComponent(fileId)}/blob`,
      { headers: { "X-Inbox-Owner-Token": ownerToken } },
    );
    if (!response.ok || !response.body) throw await buildApiError(response, `inbox download failed (${response.status})`);
    return response.body;
  }

  async inboxOwnerDeleteFile(inboxId: string, fileId: string, ownerToken: string): Promise<void> {
    const response = await this.request(
      `/api/inbox/${encodeURIComponent(inboxId)}/owner/files/${encodeURIComponent(fileId)}`,
      { method: "DELETE", headers: { "X-Inbox-Owner-Token": ownerToken } },
    );
    if (!response.ok) throw await buildApiError(response, `inbox file delete failed (${response.status})`);
  }

  inboxPatch(
    inboxId: string,
    ownerToken: string,
    body: { display_name?: string; is_paused?: boolean; upload_pin?: string | null },
  ): Promise<InboxPatchResponse> {
    return this.json(`/api/inbox/${encodeURIComponent(inboxId)}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json", "X-Inbox-Owner-Token": ownerToken },
      body: JSON.stringify(body),
    });
  }

  async inboxBurn(inboxId: string, ownerToken: string): Promise<void> {
    const response = await this.request(`/api/inbox/${encodeURIComponent(inboxId)}`, {
      method: "DELETE",
      headers: { "X-Inbox-Owner-Token": ownerToken },
    });
    if (!response.ok) throw await buildApiError(response, `inbox burn failed (${response.status})`);
  }
}

export async function retry<T>(operation: () => Promise<T>, attempts = 3): Promise<T> {
  let last: unknown;
  for (let i = 0; i < attempts; i++) {
    try { return await operation(); }
    catch (error) {
      last = error;
      if (error instanceof ApiError) {
        if (error.status === 429 && (error.serverError === "rate_limit_exceeded" || (error.retryAfterSeconds ?? 0) > 10)) {
          throw error;
        }
        if (error.status >= 400 && error.status < 500 && ![408, 429].includes(error.status)) {
          throw error;
        }
      }
      if (i + 1 < attempts) await new Promise((resolve) => setTimeout(resolve, 1000 * (i + 1)));
    }
  }
  throw last;
}
