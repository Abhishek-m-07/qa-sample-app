import { APIRequestContext, expect, request } from '@playwright/test';

import { Account, apiBaseUrl } from './env';

export interface ScanDto {
  id: string;
  status: 'RUNNING' | 'COMPLETED' | 'FAILED';
  started_at: string;
  finished_at: string | null;
  account_ids: string[];
  counts: { PASS: number; FAIL: number; CANNOT_SCAN: number };
  fail_by_severity: Record<'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW', number>;
  score: number | null;
  account_scores: Record<string, number | null>;
}

export interface FindingDto {
  id: number;
  check_id: string;
  provider: 'aws' | 'azure' | 'gcp';
  account_id: string;
  status: 'PASS' | 'FAIL' | 'CANNOT_SCAN';
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  resource_id: string | null;
  resource_description: string | null;
}

/**
 * Test-data helper that talks to the REST API directly (API-key auth). The UI is never used to *arrange* data, so
 * a UI defect cannot break an unrelated test's setup. Every scan it creates is deleted again by dispose().
 */
export class ApiHelper {
  private created: string[] = [];

  private constructor(
    private readonly ctx: APIRequestContext,
    readonly who: Account,
  ) {}

  static async create(who: Account): Promise<ApiHelper> {
    const ctx = await request.newContext({ baseURL: apiBaseUrl(), extraHTTPHeaders: { 'X-API-Key': who.key } });
    return new ApiHelper(ctx, who);
  }

  async getScan(id: string): Promise<ScanDto> {
    const res = await this.ctx.get(`/api/scans/${id}`);
    expect(res.status(), `GET scan ${id}`).toBe(200);
    return res.json();
  }

  async scanStatus(id: string): Promise<number> {
    return (await this.ctx.get(`/api/scans/${id}`)).status();
  }

  async startScan(accountIds?: string[]): Promise<ScanDto> {
    const res = await this.ctx.post('/api/scans', { data: accountIds ? { account_ids: accountIds } : {} });
    expect(res.status(), await res.text()).toBe(202);
    const scan: ScanDto = await res.json();
    this.created.push(scan.id);
    return scan;
  }

  /** Start a scan and wait (polling with a deadline, never sleeping blindly) until it is no longer RUNNING. */
  async createCompletedScan(accountIds?: string[]): Promise<ScanDto> {
    const scan = await this.startScan(accountIds);
    await expect
      .poll(async () => (await this.getScan(scan.id)).status, { timeout: 30_000, message: `scan ${scan.id} finishing` })
      .not.toBe('RUNNING');
    return this.getScan(scan.id);
  }

  /** Upload a snapshot (presign + PUT) and scan it; returns the finished scan. */
  async createScanFromSnapshot(snapshot: unknown): Promise<ScanDto> {
    const presign = await this.ctx.post('/api/uploads/presign', { data: { filename: 'e2e.json' } });
    expect(presign.status()).toBe(201);
    const { upload_id, upload_url } = await presign.json();
    const put = await this.ctx.put(upload_url, { data: snapshot });
    expect(put.status(), await put.text()).toBe(200);
    const res = await this.ctx.post('/api/scans', { data: { upload_id } });
    expect(res.status(), await res.text()).toBe(202);
    const scan: ScanDto = await res.json();
    this.created.push(scan.id);
    await expect
      .poll(async () => (await this.getScan(scan.id)).status, { timeout: 30_000 })
      .not.toBe('RUNNING');
    return this.getScan(scan.id);
  }

  /** Register a scan created outside this helper (e.g. through the UI) so dispose() removes it. */
  track(id: string): void {
    this.created.push(id);
  }

  async findings(scanId: string, query: Record<string, string> = {}): Promise<FindingDto[]> {
    const params = new URLSearchParams({ ...query, page_size: '100' });
    const res = await this.ctx.get(`/api/scans/${scanId}/findings?${params}`);
    expect(res.status()).toBe(200);
    return (await res.json()).items;
  }

  async listScanIds(): Promise<string[]> {
    const res = await this.ctx.get('/api/scans?page_size=100');
    return (await res.json()).items.map((s: ScanDto) => s.id);
  }

  async deleteScan(id: string): Promise<void> {
    await this.ctx.delete(`/api/scans/${id}`);
  }

  async dispose(): Promise<void> {
    for (const id of [...this.created].reverse()) {
      try {
        await expect.poll(async () => (await this.getScan(id)).status, { timeout: 30_000 }).not.toBe('RUNNING');
        await this.ctx.delete(`/api/scans/${id}`);
      } catch {
        /* best-effort teardown: never mask the real test failure */
      }
    }
    this.created = [];
    await this.ctx.dispose();
  }
}

export function awsSnapshot(accountId: string, resources: Record<string, unknown>, errors: Record<string, string> = {}) {
  return {
    snapshot_taken_at: '2026-11-01T00:00:00Z',
    accounts: [
      { provider: 'aws', account_id: accountId, name: accountId, simulated_latency_ms: 0, errors, resources },
    ],
  };
}
