const STORAGE_KEY = 'ai-threat-assistance.anonymous-device.v1';
const VALID_ID = /^[A-Za-z0-9_-]{43}$/;
let memoryId: string | null = null;

function createId(): string {
  const bytes = new Uint8Array(32);
  window.crypto.getRandomValues(bytes);
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return window.btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

/** Persistent anonymous bearer token for this browser profile; never a hardware fingerprint. */
export function getAnonymousDeviceId(): string {
  if (memoryId) return memoryId;
  try {
    const existing = window.localStorage.getItem(STORAGE_KEY);
    if (existing && VALID_ID.test(existing)) {
      memoryId = existing;
      return existing;
    }
    const created = createId();
    window.localStorage.setItem(STORAGE_KEY, created);
    memoryId = created;
    return created;
  } catch {
    // Private browsing/storage restrictions: this ID lasts only until the page is closed.
    memoryId = createId();
    return memoryId;
  }
}
