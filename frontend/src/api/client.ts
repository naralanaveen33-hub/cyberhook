/** Typed API client. One place that knows about tokens, errors and refresh. */
import type { WsFrame } from "@/types";

const API_BASE = import.meta.env.VITE_API_BASE ?? "";
const PREFIX = `${API_BASE}/api/v1`;

const ACCESS_KEY = "cs.access";
const REFRESH_KEY = "cs.refresh";

export const tokens = {
  get access() {
    return localStorage.getItem(ACCESS_KEY);
  },
  get refresh() {
    return localStorage.getItem(REFRESH_KEY);
  },
  set(access: string, refresh: string) {
    localStorage.setItem(ACCESS_KEY, access);
    localStorage.setItem(REFRESH_KEY, refresh);
  },
  clear() {
    localStorage.removeItem(ACCESS_KEY);
    localStorage.removeItem(REFRESH_KEY);
  },
};

/** RFC7807 problem document, as returned by the backend. */
export class ApiError extends Error {
  status: number;
  detail: string;
  code: string;
  errors: { field: string; code: string }[];
  requestId?: string;

  constructor(status: number, body: any) {
    super(body?.detail || body?.title || `Request failed (${status})`);
    this.status = status;
    this.detail = body?.detail ?? "";
    this.code = String(body?.type ?? "").split("/").pop() ?? "error";
    this.errors = body?.errors ?? [];
    this.requestId = body?.request_id;
  }
}

let refreshing: Promise<boolean> | null = null;

async function tryRefresh(): Promise<boolean> {
  if (!tokens.refresh) return false;
  // Collapse concurrent 401s into one refresh, or a page with eight queries
  // burns eight single-use refresh tokens and logs the user out.
  refreshing ??= (async () => {
    try {
      const res = await fetch(`${PREFIX}/auth/refresh`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ refresh_token: tokens.refresh }),
      });
      if (!res.ok) return false;
      const data = await res.json();
      tokens.set(data.access_token, data.refresh_token);
      return true;
    } catch {
      return false;
    } finally {
      setTimeout(() => (refreshing = null), 0);
    }
  })();
  return refreshing;
}

async function request<T>(
  path: string,
  init: RequestInit = {},
  retry = true,
): Promise<T> {
  const headers = new Headers(init.headers);
  if (!(init.body instanceof FormData)) headers.set("Content-Type", "application/json");
  if (tokens.access) headers.set("Authorization", `Bearer ${tokens.access}`);

  const res = await fetch(`${PREFIX}${path}`, { ...init, headers });

  if (res.status === 401 && retry && tokens.refresh) {
    if (await tryRefresh()) return request<T>(path, init, false);
    tokens.clear();
    window.dispatchEvent(new CustomEvent("cs:signed-out"));
  }

  if (res.status === 204) return undefined as T;

  const text = await res.text();
  const body = text ? safeJson(text) : null;
  if (!res.ok) throw new ApiError(res.status, body ?? { detail: text.slice(0, 300) });
  return body as T;
}

function safeJson(text: string) {
  try {
    return JSON.parse(text);
  } catch {
    return { detail: text };
  }
}

export const api = {
  get: <T,>(path: string) => request<T>(path),
  post: <T,>(path: string, body?: unknown) =>
    request<T>(path, { method: "POST", body: body === undefined ? undefined : JSON.stringify(body) }),
  patch: <T,>(path: string, body: unknown) =>
    request<T>(path, { method: "PATCH", body: JSON.stringify(body) }),
  put: <T,>(path: string, body: unknown) =>
    request<T>(path, { method: "PUT", body: JSON.stringify(body) }),
  del: <T,>(path: string) => request<T>(path, { method: "DELETE" }),

  /** Blob download that still carries the bearer token. */
  async download(path: string, filename: string) {
    const res = await fetch(`${PREFIX}${path}`, {
      headers: tokens.access ? { Authorization: `Bearer ${tokens.access}` } : {},
    });
    if (!res.ok) throw new ApiError(res.status, safeJson(await res.text()));
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  },
};

export function wsUrl(): string {
  const base = import.meta.env.VITE_WS_BASE;
  if (base) return `${base}/ws?token=${encodeURIComponent(tokens.access ?? "")}`;
  const proto = location.protocol === "https:" ? "wss:" : "ws:";
  return `${proto}//${location.host}/ws?token=${encodeURIComponent(tokens.access ?? "")}`;
}

export type { WsFrame };
