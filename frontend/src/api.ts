import {
  FINDINGS_PAGE_SIZE,
  SCANS_PAGE_SIZE,
  type Account,
  type Finding,
  type FindingFilters,
  type Page,
  type Role,
  type Scan,
  type UserProfile,
} from './types';

export interface AuthCredential {
  mode: 'apikey' | 'bearer';
  token: string;
}

export const UNREACHABLE = "Can't reach the Mini Gauntlet API. Check that it's running, then try again.";

export class ApiError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
  }
}

function buildHeaders(cred: AuthCredential | null, hasBody: boolean): Record<string, string> {
  const headers: Record<string, string> = {};
  if (cred) {
    if (cred.mode === 'apikey') {
      headers['X-API-Key'] = cred.token;
    } else {
      headers['Authorization'] = `Bearer ${cred.token}`;
    }
  }
  if (hasBody) {
    headers['Content-Type'] = 'application/json';
  }
  return headers;
}

async function parseErrorMessage(response: Response): Promise<string> {
  if (response.status >= 502 && response.status <= 504) {
    return UNREACHABLE;
  }
  try {
    const body = (await response.json()) as { detail?: unknown };
    if (typeof body.detail === 'string') {
      return body.detail;
    }
    if (Array.isArray(body.detail)) {
      return body.detail.map((d: { msg?: string }) => d.msg ?? String(d)).join('; ');
    }
  } catch {
    // ignore non-JSON
  }
  return `API returned ${response.status} ${response.statusText}`.trim();
}

async function request(
  path: string,
  cred: AuthCredential | null,
  init: RequestInit = {},
): Promise<Response> {
  const headers = buildHeaders(cred, Boolean(init.body));
  let response: Response;
  try {
    response = await fetch(`/api${path}`, { ...init, headers });
  } catch (err) {
    if (err instanceof DOMException && err.name === 'AbortError') {
      throw err;
    }
    throw new ApiError(0, UNREACHABLE);
  }
  if (!response.ok) {
    throw new ApiError(response.status, await parseErrorMessage(response));
  }
  return response;
}

async function getJson<T>(path: string, cred: AuthCredential, signal?: AbortSignal): Promise<T> {
  const res = await request(path, cred, { signal });
  return (await res.json()) as T;
}

export async function loginStep1(
  email: string,
  password: string,
): Promise<{ mfa_required: boolean; challenge_token: string }> {
  const res = await request('/auth/login', null, {
    method: 'POST',
    body: JSON.stringify({ email, password }),
  });
  return (await res.json()) as { mfa_required: boolean; challenge_token: string };
}

export async function verifyMfaStep2(
  challenge_token: string,
  code: string,
): Promise<{ access_token: string; org_id: string; role: Role }> {
  const res = await request('/auth/mfa', null, {
    method: 'POST',
    body: JSON.stringify({ challenge_token, code }),
  });
  return (await res.json()) as { access_token: string; org_id: string; role: Role };
}

export function getMe(cred: AuthCredential, signal?: AbortSignal): Promise<UserProfile> {
  return getJson('/auth/me', cred, signal);
}

export function getAccounts(cred: AuthCredential, signal?: AbortSignal): Promise<Account[]> {
  return getJson('/accounts', cred, signal);
}

export function getScans(
  cred: AuthCredential,
  page: number,
  signal?: AbortSignal,
): Promise<Page<Scan>> {
  return getJson(`/scans?page=${page}&page_size=${SCANS_PAGE_SIZE}`, cred, signal);
}

export function getScan(cred: AuthCredential, scanId: string, signal?: AbortSignal): Promise<Scan> {
  return getJson(`/scans/${encodeURIComponent(scanId)}`, cred, signal);
}

function filterQuery(filters: FindingFilters): URLSearchParams {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(filters)) {
    if (v) {
      q.set(k, v);
    }
  }
  return q;
}

export function getFindings(
  cred: AuthCredential,
  scanId: string,
  filters: FindingFilters,
  page: number,
  signal?: AbortSignal,
): Promise<Page<Finding>> {
  const q = filterQuery(filters);
  q.set('page', String(page));
  q.set('page_size', String(FINDINGS_PAGE_SIZE));
  return getJson(`/scans/${encodeURIComponent(scanId)}/findings?${q}`, cred, signal);
}

export async function getFindingsCsv(
  cred: AuthCredential,
  scanId: string,
  filters: FindingFilters,
): Promise<Blob> {
  const res = await request(
    `/scans/${encodeURIComponent(scanId)}/findings.csv?${filterQuery(filters)}`,
    cred,
  );
  return res.blob();
}

export async function startScan(cred: AuthCredential, accountIds: string[]): Promise<Scan> {
  const res = await request('/scans', cred, {
    method: 'POST',
    body: JSON.stringify({ account_ids: accountIds }),
  });
  return (await res.json()) as Scan;
}

export async function deleteScan(cred: AuthCredential, scanId: string): Promise<void> {
  await request(`/scans/${encodeURIComponent(scanId)}`, cred, { method: 'DELETE' });
}
