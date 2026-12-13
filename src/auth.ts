const AUTH_ORIGIN = "https://auth.cedrikewers.com";

export interface AuthUser {
  email: string;
  email_verified: boolean;
}

/**
 * Display-only hint cookie set by the auth service. Readable and spoofable —
 * never used for authorization; enforcement happens server-side via the
 * HttpOnly cew_token JWT cookie.
 */
export function readUserCookie(): AuthUser | null {
  const m = document.cookie.match(/(?:^|;\s*)cew_user=([^;]*)/);
  if (!m) return null;
  try {
    const b64 = m[1].replace(/-/g, "+").replace(/_/g, "/");
    const data = JSON.parse(atob(b64)) as AuthUser;
    return typeof data.email === "string" && data.email ? data : null;
  } catch {
    return null;
  }
}

let refreshing: Promise<AuthUser | null> | null = null;

/**
 * Silent renewal via the HttpOnly refresh cookie. Only needed when the JWT
 * cookie has expired (~weekly); normal page loads make no auth requests.
 */
export function refreshSession(): Promise<AuthUser | null> {
  if (!refreshing) {
    refreshing = (async () => {
      try {
        const res = await fetch(`${AUTH_ORIGIN}/api/refresh`, {
          method: "POST",
          credentials: "include",
        });
        if (!res.ok) return null;
        const data = (await res.json()) as { user: AuthUser };
        return data.user;
      } catch {
        return null;
      } finally {
        refreshing = null;
      }
    })();
  }
  return refreshing;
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
    // best effort; cookies are cleared server-side
  }
}
