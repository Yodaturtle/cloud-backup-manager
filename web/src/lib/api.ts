// Minimal API client. All state changing requests carry the custom request
// header (CSRF protection for unauthenticated endpoints) and the session
// bound CSRF token.

export interface ApiErrorBody {
  code: string;
  message: string;
  fields?: Record<string, string>;
  error_id?: string;
  detail?: Record<string, unknown>;
}

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly fields: Record<string, string>;
  readonly errorId?: string;
  readonly detail: Record<string, unknown>;
  constructor(status: number, body: ApiErrorBody) {
    super(body.message);
    this.status = status;
    this.code = body.code;
    this.fields = body.fields ?? {};
    this.errorId = body.error_id;
    this.detail = body.detail ?? {};
  }
}

let csrfToken = "";
export function setCsrfToken(token: string | undefined): void {
  csrfToken = token ?? "";
}

type StepUpHandler = () => Promise<boolean>;
let stepUpHandler: StepUpHandler | null = null;
/** Registers the UI that asks the user to confirm their identity. */
export function onStepUpRequired(h: StepUpHandler | null): void {
  stepUpHandler = h;
}

type UnauthorizedHandler = () => void;
let unauthorizedHandler: UnauthorizedHandler | null = null;
export function onUnauthorized(h: UnauthorizedHandler | null): void {
  unauthorizedHandler = h;
}

async function send<T>(method: string, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = { Accept: "application/json" };
  if (method !== "GET") {
    headers["X-CBM-Request"] = "1";
    if (csrfToken) headers["X-CSRF-Token"] = csrfToken;
  }
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const res = await fetch(path, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
    credentials: "same-origin",
    cache: "no-store",
  });
  const text = await res.text();
  let data: unknown = null;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      throw new ApiError(res.status, { code: "INVALID_RESPONSE", message: "The server returned an invalid response." });
    }
  }
  if (!res.ok) {
    const err = (data as { error?: ApiErrorBody } | null)?.error;
    throw new ApiError(res.status, err ?? { code: "HTTP_" + res.status, message: res.statusText });
  }
  return data as T;
}

/**
 * Performs a request. If the server demands a fresh authentication, the
 * registered step-up dialog is shown and the request is repeated once.
 */
export async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  try {
    return await send<T>(method, path, body);
  } catch (e) {
    if (e instanceof ApiError && e.code === "STEP_UP_REQUIRED" && stepUpHandler) {
      if (await stepUpHandler()) return send<T>(method, path, body);
    }
    if (e instanceof ApiError && e.code === "UNAUTHENTICATED" && unauthorizedHandler) {
      unauthorizedHandler();
    }
    throw e;
  }
}

export const api = {
  get: <T>(path: string) => request<T>("GET", path),
  post: <T>(path: string, body: unknown = {}) => request<T>("POST", path, body),
  patch: <T>(path: string, body: unknown) => request<T>("PATCH", path, body),
  put: <T>(path: string, body: unknown) => request<T>("PUT", path, body),
  del: <T>(path: string) => request<T>("DELETE", path),
};

/**
 * Downloads a file from an endpoint that may require step-up: errors are
 * JSON (handled like other requests), success is saved as a file.
 */
export async function download(path: string, retry = true): Promise<void> {
  const res = await fetch(path, { credentials: "same-origin", cache: "no-store" });
  if (!res.ok) {
    let body: ApiErrorBody = { code: "HTTP_" + res.status, message: res.statusText };
    try {
      body = ((await res.json()) as { error: ApiErrorBody }).error ?? body;
    } catch { /* not JSON */ }
    const err = new ApiError(res.status, body);
    if (retry && err.code === "STEP_UP_REQUIRED" && stepUpHandler && (await stepUpHandler())) return download(path, false);
    throw err;
  }
  const name = /filename="([^"]+)"/.exec(res.headers.get("Content-Disposition") ?? "")?.[1] ?? "download";
  const url = URL.createObjectURL(await res.blob());
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 10000);
}
