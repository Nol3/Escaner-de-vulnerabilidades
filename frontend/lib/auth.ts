export const ACCESS_COOKIE_NAME = "vuln-scanner-token";
export const REFRESH_STORAGE_KEY = "vuln-scanner-refresh";

export function cookieAttrs(): string {
  if (typeof window === "undefined") return "; path=/; SameSite=Strict";
  const secure = window.location.protocol === "https:" ? "; Secure" : "";
  return `; path=/; SameSite=Strict${secure}`;
}

export function writeAccessCookie(access: string): void {
  document.cookie = `${ACCESS_COOKIE_NAME}=${access}${cookieAttrs()}`;
}

export function clearAccessCookie(): void {
  document.cookie = `${ACCESS_COOKIE_NAME}=; path=/; Max-Age=0; SameSite=Strict`;
}

export function getToken(): string | null {
  if (typeof window === "undefined") return null;
  return localStorage.getItem(ACCESS_COOKIE_NAME);
}

export function getRefreshToken(): string | null {
  if (typeof window === "undefined") return null;
  return localStorage.getItem(REFRESH_STORAGE_KEY);
}

export function setTokens(access: string, refresh?: string): void {
  localStorage.setItem(ACCESS_COOKIE_NAME, access);
  writeAccessCookie(access);
  if (refresh) {
    localStorage.setItem(REFRESH_STORAGE_KEY, refresh);
  }
}

export function clearToken(): void {
  localStorage.removeItem(ACCESS_COOKIE_NAME);
  localStorage.removeItem(REFRESH_STORAGE_KEY);
  clearAccessCookie();
}
