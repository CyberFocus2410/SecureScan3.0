/**
 * Centralized, cookie-authenticated, CSRF-protected API client (Phase 02.6).
 * - Never stores session bearer credentials or provider tokens in localStorage/sessionStorage.
 * - Keeps CSRF synchronizer token strictly in memory.
 * - Never sends legacy X-Session-ID on authenticated requests.
 * - Never retries unsafe mutations automatically.
 */

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
  }
}

export function resolveTrustedApiBaseUrl(rawOverride?: string): string {
  const env = (import.meta as unknown as { env?: Record<string, string | undefined> }).env;
  const raw = (rawOverride ?? env?.VITE_API_BASE_URL ?? env?.VITE_API_URL ?? '')
    .trim()
    .replace(/\/api\/v1\/?$/, '')
    .replace(/\/+$/, '');
  if (!raw) {
    return '/api/v1';
  }
  try {
    const parsed = new URL(raw);
    const isLocal = parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1';
    if (parsed.protocol !== 'https:' && !(parsed.protocol === 'http:' && isLocal)) {
      throw new Error('Untrusted API origin scheme');
    }
    return `${parsed.origin}/api/v1`;
  } catch {
    throw new Error('Invalid or untrusted API base URL configuration.');
  }
}

let inMemoryCsrfToken: string | null = null;
let unauthorizedHandler: (() => void) | null = null;

export function setInMemoryCsrfToken(token: string | null): void {
  inMemoryCsrfToken = token ? token.trim() : null;
}

export function getInMemoryCsrfToken(): string | null {
  return inMemoryCsrfToken;
}

export function clearSecurityClientState(): void {
  inMemoryCsrfToken = null;
}

export function registerUnauthorizedHandler(handler: (() => void) | null): void {
  unauthorizedHandler = handler;
}

const MUTATION_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

export interface SecureRequestOptions {
  method?: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
  body?: unknown;
  signal?: AbortSignal;
  responseType?: 'json' | 'text' | 'blob';
  extraHeaders?: Record<string, string>;
  baseUrlOverride?: string;
}

function sanitizeErrorMessage(status: number, rawMessage?: string): string {
  if (status === 401) return 'Authentication required or session expired.';
  if (status === 403) return rawMessage || 'You do not have permission for this operation.';
  if (status === 404) return 'Requested resource was not found or is outside your authorized scope.';
  if (status === 409) return rawMessage || 'Conflict with current resource or ownership state.';
  if (status === 429) return 'Rate limit exceeded. Please wait before retrying.';
  if (status >= 500) return rawMessage || 'Server error while processing request.';
  return rawMessage || `Request failed with status ${status}.`;
}

export async function secureRequest<T>(path: string, options: SecureRequestOptions = {}): Promise<T> {
  const method = options.method ?? 'GET';
  const baseUrl = resolveTrustedApiBaseUrl(options.baseUrlOverride);
  const url = path.startsWith('/') ? `${baseUrl}${path}` : `${baseUrl}/${path}`;

  const headers: Record<string, string> = {
    ...(options.extraHeaders ?? {}),
  };

  let bodyPayload: BodyInit | undefined;
  if (options.body instanceof FormData) {
    bodyPayload = options.body;
  } else if (options.body !== undefined) {
    headers['Content-Type'] = 'application/json';
    bodyPayload = JSON.stringify(options.body);
  }

  if (MUTATION_METHODS.has(method) && inMemoryCsrfToken) {
    headers['X-CSRF-Token'] = inMemoryCsrfToken;
  }

  const res = await fetch(url, {
    method,
    headers,
    body: bodyPayload,
    credentials: 'include',
    signal: options.signal,
  });

  if (!res.ok) {
    let errCode = `HTTP_${res.status}`;
    let rawMsg: string | undefined;
    try {
      const parsed = await res.json();
      if (parsed?.error?.code) errCode = String(parsed.error.code);
      if (parsed?.error?.message) rawMsg = String(parsed.error.message);
      else if (typeof parsed?.detail === 'string') rawMsg = parsed.detail;
    } catch {
      // Ignore non-JSON error bodies
    }
    if (res.status === 401) {
      clearSecurityClientState();
      unauthorizedHandler?.();
    }
    throw new ApiError(res.status, errCode, sanitizeErrorMessage(res.status, rawMsg));
  }

  if (options.responseType === 'text') {
    return (await res.text()) as T;
  }
  if (options.responseType === 'blob') {
    return (await res.blob()) as T;
  }
  return (await res.json()) as T;
}
