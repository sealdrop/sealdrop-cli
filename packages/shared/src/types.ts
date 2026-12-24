import type { KeyExchange } from "./schemas.js";

// DB row types — mirrored in Postgres and D1 schemas

export interface SendFile {
  file_id: string;
  object_key: string;
  encrypted_metadata: string; // base64
  metadata_iv: string; // base64
  file_iv: string; // base64
  size_bytes: number;
  chunk_count: number;
  delete_token: string | null;
  created_at: string; // ISO
  expires_at: string; // ISO
  remaining_downloads: number;
  upload_complete: boolean;
  deleted_at: string | null;
  storage_cleaned_at?: string | null; // ISO when durable storage cleanup completed
  uploaded_parts: string; // legacy JSON: number[]
}

export interface ReceiveSession {
  drop_id: string;
  key_exchange: KeyExchange;
  public_key: string; // base64url raw X-Wing public key (v2) or SPKI P-256 public key (legacy v1)
  created_at: string;
  expires_at: string;
  max_files: number;
  received_file_count: number;
  closed_at: string | null;
}

export interface ReceivedFile {
  received_file_id: string;
  drop_id: string;
  key_exchange: KeyExchange;
  object_key: string;
  encrypted_metadata: string; // base64
  metadata_iv: string; // base64
  file_iv: string; // base64
  wrapped_file_key: string; // base64 — AES file key wrapped to owner public key
  ephemeral_public_key: string | null; // legacy v1 only — ephemeral ECDH key used for wrapping
  kem_ciphertext: string | null; // v2 only — X-Wing encapsulation ciphertext
  wrapped_key_iv: string; // base64
  size_bytes: number;
  chunk_count: number;
  created_at: string;
  upload_complete: boolean;
  deleted_at: string | null;
  storage_cleaned_at?: string | null; // ISO when durable storage cleanup completed
  uploaded_parts: string; // legacy JSON: number[]
}

// API response types

export interface ApiError {
  error: string;
}

export interface SendInitResponse {
  file_id: string;
  delete_token?: string;
}

export type SendFileLifecycleStatus = "active" | "downloaded" | "revoked" | "expired";

export interface SendFileStatusResponse {
  status: SendFileLifecycleStatus;
  remaining_downloads: number;
  storage_cleaned: boolean;
  expires_at: string;
}

export interface SendMetadataResponse {
  encrypted_metadata: string;
  metadata_iv: string;
  file_iv: string;
  size_bytes: number;
  chunk_count?: number;
  expires_at: string;
  remaining_downloads: number;
}

export interface ReceiveInitResponse {
  drop_id: string;
}

export interface ReceiveSessionResponse {
  drop_id: string;
  key_exchange: KeyExchange;
  public_key: string;
  expires_at: string;
  max_files: number;
  received_file_count: number;
  is_open: boolean;
}

export interface ReceiveFileInitResponse {
  received_file_id: string;
}

export interface ReceivedFileRecord {
  received_file_id: string;
  key_exchange: KeyExchange;
  encrypted_metadata: string;
  metadata_iv: string;
  file_iv: string;
  wrapped_file_key: string;
  ephemeral_public_key: string | null;
  kem_ciphertext: string | null;
  wrapped_key_iv: string;
  size_bytes: number;
  chunk_count: number;
  created_at: string;
}

export interface OwnerFilesResponse {
  files: ReceivedFileRecord[];
}

export type ExpiryMessage =
  | { type: "send_file"; file_id: string; object_key: string; expires_at: string }
  | { type: "receive_session"; drop_id: string; expires_at: string };

export interface UploadStatusResponse {
  part_count: number;
  uploaded_parts: number[];
}

export interface PublicLimitsResponse {
  free_max_file_size_bytes: number;
  free_daily_upload_bytes: number | null;
  free_hourly_upload_count: number | null;
  plus_max_file_size_bytes: number | null;
  plus_daily_upload_bytes: number | null;
  plus_hourly_upload_count: number | null;
  max_active_storage_bytes: number | null;
  hard_max_file_size_bytes: number;
}

export type PlusPlan = "plus_monthly" | "plus_yearly" | "plus_lifetime";

export interface PlusStatusResponse {
  active: boolean;
  source?: "token" | "storekit";
  plan?: PlusPlan | string;
  expires_at?: string | null;
  reason?: string;
  limits: {
    max_file_size_bytes: number;
    daily_upload_bytes: number | null;
    hourly_upload_count: number | null;
  };
}

export interface CliConfigResponse {
  upload_authorization_required: boolean;
  verification_url: string;
  max_file_size_bytes?: number;
  free_max_file_size_bytes?: number;
  plus_active?: boolean;
}

export interface CliUploadGrantResponse {
  status: "approved";
  grant_id: string;
  expires_at: string;
}

export interface P2PIceServer {
  urls: string | string[];
  username?: string;
  credential?: string;
}

export interface P2PRoomInitResponse {
  room_id: string;
  host_token: string;
  expires_at: string;
  ice_servers?: P2PIceServer[];
}

export type PersonalInboxTier = "free" | "plus";
export type InboxUnavailableReason = "paused" | "inactive" | "full";

export interface InboxCreateResponse {
  inbox_id: string;
  tier: PersonalInboxTier;
  max_files: number;
  max_storage_bytes: number;
  max_file_size_bytes: number;
  file_ttl_days: number;
  inactivity_days: number;
  created_at: string;
  expires_after_inactivity_at: string;
}

export interface InboxPublicInfoResponse {
  inbox_id: string;
  display_name: string;
  key_exchange: KeyExchange;
  public_key: string;
  is_accepting: boolean;
  requires_pin: boolean;
  unavailable_reason: InboxUnavailableReason | null;
  max_file_size_bytes: number;
}

export interface InboxFileInitResponse {
  file_id: string;
  expires_at: string;
}

export interface InboxFileRecord {
  file_id: string;
  key_exchange: KeyExchange;
  encrypted_metadata: string;
  metadata_iv: string;
  file_iv: string;
  wrapped_file_key: string;
  kem_ciphertext: string;
  wrapped_key_iv: string;
  size_bytes: number;
  chunk_count: number;
  created_at: string;
  expires_at: string;
}

export interface InboxOwnerStatus {
  inbox_id: string;
  display_name: string;
  tier: PersonalInboxTier;
  key_exchange: KeyExchange;
  public_key: string;
  is_paused: boolean;
  auto_paused_reason: "inactive" | null;
  requires_pin: boolean;
  file_count: number;
  storage_used_bytes: number;
  max_files: number;
  max_storage_bytes: number;
  max_file_size_bytes: number;
  file_ttl_days: number;
  inactivity_days: number;
  last_owner_seen_at: string;
  created_at: string;
}

export interface InboxOwnerFilesResponse {
  inbox: InboxOwnerStatus;
  files: InboxFileRecord[];
}

export interface InboxPatchResponse {
  inbox: InboxOwnerStatus;
}

export interface InboxDomainResolveResponse extends InboxPublicInfoResponse {
  domain: string;
  fingerprint: string;
}

export interface InboxOwnerSummaryResponse {
  file_count: number;
  is_paused: boolean;
  auto_paused_reason: "inactive" | null;
}
