const AUTH_ORIGIN = "https://auth.cedrikewers.com";

export interface AuthUser {
  id: string;
  email: string;
  email_verified: boolean;
}

let accessToken: string | null = null;
let pending: Promise<AuthUser | null> | null = null;

/** In-memory access token for future API calls (never persisted). */
export function getAccessToken(): string | null {
  return accessToken;
}

/** Exchange the shared .cedrikewers.com session cookie for an access token. */
export function refreshSession(): Promise<AuthUser | null> {
  if (!pending) {
    pending = (async () => {
      try {
        const res = await fetch(`${AUTH_ORIGIN}/api/refresh`, {
          method: "POST",
          credentials: "include",
        });
        if (!res.ok) {
          accessToken = null;
          return null;
        }
        const data = (await res.json()) as { access_token: string; user: AuthUser };
        accessToken = data.access_token;
        return data.user;
      } catch {
        accessToken = null;
        return null;
      } finally {
        pending = null;
      }
    })();
  }
  return pending;
}

export function loginUrl(returnPath = "/"): string {
  return `${AUTH_ORIGIN}/?redirect_uri=${encodeURIComponent(window.location.origin + returnPath)}`;
}

export function accountUrl(): string {
  return `${AUTH_ORIGIN}/account`;
}

export async function logout(): Promise<void> {
  try {
    await fetch(`${AUTH_ORIGIN}/api/logout`, { method: "POST", credentials: "include" });
  } catch {
    // best effort; cookie clearing happens server-side
  }
  accessToken = null;
}
