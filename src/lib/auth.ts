import { createHmac, randomBytes, scryptSync, timingSafeEqual } from "crypto";

const ACCESS_CODE = process.env.ADMIN_ACCESS_CODE || "council2026";

export const SESSION_MAX_AGE_SECONDS = 60 * 60 * 8; // 8 hours

// Deriving the key from both values means changing either one signs everyone out.
// Without SESSION_SECRET, a stolen cookie could be used to guess a weak access
// code offline; scrypt slows that down but does not prevent it.
const SIGNING_KEY = scryptSync(
  ACCESS_CODE,
  `budget-kcc-session:${process.env.SESSION_SECRET || ""}`,
  32
);

function sign(payload: string): Buffer {
  return createHmac("sha256", SIGNING_KEY).update(payload).digest();
}

export function verifyAccessCode(code: unknown): boolean {
  if (typeof code !== "string") return false;
  // Compare fixed-length digests so timing does not reveal the code.
  return timingSafeEqual(sign(code), sign(ACCESS_CODE));
}

/** Token format: `<expiry ms>.<nonce>.<signature>`. It holds no secrets. */
export function getSessionToken(): string {
  const expiresAt = Date.now() + SESSION_MAX_AGE_SECONDS * 1000;
  const payload = `${expiresAt}.${randomBytes(16).toString("base64url")}`;
  return `${payload}.${sign(payload).toString("base64url")}`;
}

export function verifySession(token: string | null): boolean {
  if (!token) return false;

  const parts = token.split(".");
  if (parts.length !== 3) return false;
  const [expiresAt, nonce, signature] = parts;

  const actual = Buffer.from(signature, "base64url");
  const expected = sign(`${expiresAt}.${nonce}`);
  if (actual.length !== expected.length || !timingSafeEqual(actual, expected)) {
    return false;
  }

  return Date.now() < Number(expiresAt);
}
