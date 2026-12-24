export const MAX_FILE_SIZE_BYTES = 200 * 1024 * 1024 * 1024; // 200 GiB
export const MAX_SEND_EXPIRY_DAYS = 7;
export const MAX_RECEIVE_EXPIRY_DAYS = 7;
export const MAX_FILES_PER_DROP = 3;
export const FILE_ID_BYTES = 16;
export const DROP_ID_BYTES = 16;
export const CHUNK_SIZE_BYTES = 10 * 1024 * 1024; // 10 MiB
export const TRANSPORT_CHUNKS_PER_PART = 8; // ~80 MiB request bodies, below common Worker limits

// Personal Sealed Inbox limits (zero-account persistent drop targets)
export const INBOX_ID_BYTES = 16;
export const INBOX_DISPLAY_NAME_MAX_CHARS = 80;
export const INBOX_PIN_MIN_CHARS = 4;
export const INBOX_PIN_MAX_CHARS = 32;
export const INBOX_PIN_KDF_ITERATIONS = 100_000;
export const INBOX_PIN_SALT_BYTES = 16;
export const INBOX_PIN_HASH_BYTES = 32;
export const INBOX_PIN_MAX_FAILURES_PER_WINDOW = 5;
export const INBOX_PIN_WINDOW_SECONDS = 15 * 60;
export const INBOX_STALE_UPLOAD_MS = 24 * 60 * 60 * 1000;
export const INBOX_SENDER_NAME_MAX_CHARS = 80;

export const INBOX_FREE_MAX_INBOXES = 1;
export const INBOX_FREE_MAX_FILES = 50;
export const INBOX_FREE_MAX_STORAGE_BYTES = 5 * 1024 * 1024 * 1024; // 5 GiB
export const INBOX_FREE_MAX_FILE_SIZE_BYTES = 2 * 1024 * 1024 * 1024; // 2 GiB
export const INBOX_FREE_FILE_TTL_DAYS = 14;
export const INBOX_FREE_INACTIVITY_DAYS = 90;

export const INBOX_PLUS_MAX_INBOXES = 5;
export const INBOX_PLUS_MAX_FILES = 250;
export const INBOX_PLUS_MAX_STORAGE_BYTES = 50 * 1024 * 1024 * 1024; // 50 GiB
export const INBOX_PLUS_MAX_FILE_SIZE_BYTES = 25 * 1024 * 1024 * 1024; // 25 GiB
export const INBOX_PLUS_FILE_TTL_DAYS = 30;
export const INBOX_PLUS_INACTIVITY_DAYS = 180;
export const INBOX_DNS_RATE_LIMIT_PER_MINUTE = 30;
