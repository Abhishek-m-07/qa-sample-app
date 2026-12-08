import { Page, Route } from '@playwright/test';

import { ScanDto } from './api';

export const json = (body: unknown, status = 200) => ({
  status,
  contentType: 'application/json',
  body: JSON.stringify(body),
});

export function fakeScan(overrides: Partial<ScanDto> & { id: string }): ScanDto {
  return {
    status: 'COMPLETED',
    started_at: '2026-12-01T10:00:00.000Z',
    finished_at: '2026-12-01T10:00:01.200Z',
    account_ids: ['acct-1'],
    counts: { PASS: 3, FAIL: 1, CANNOT_SCAN: 0 },
    fail_by_severity: { CRITICAL: 1, HIGH: 0, MEDIUM: 0, LOW: 0 },
    score: 75,
    account_scores: { 'acct-1': 75 },
    ...overrides,
  };
}

export function scanPage(items: ScanDto[], total = items.length, page = 1, pageSize = 20) {
  return { items, total, page, page_size: pageSize };
}

/** Matches GET /api/scans?page=..&page_size=.. (the list), but not /api/scans/<id>. */
export const SCAN_LIST = '**/api/scans?*';

/** Serve a synthetic scan list honouring page / page_size, as the real API does. */
export async function mockScanList(page: Page, all: ScanDto[]): Promise<void> {
  await page.route(SCAN_LIST, async (route: Route) => {
    const url = new URL(route.request().url());
    const p = Number(url.searchParams.get('page') ?? 1);
    const size = Number(url.searchParams.get('page_size') ?? 20);
    await route.fulfill(json(scanPage(all.slice((p - 1) * size, p * size), all.length, p, size)));
  });
}

export interface FindingMock {
  id: number;
  scan_id: string;
  check_id: string;
  title: string;
  provider: 'aws' | 'azure' | 'gcp';
  account_id: string;
  region: string | null;
  resource_id: string | null;
  status: 'PASS' | 'FAIL' | 'CANNOT_SCAN';
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  details: string;
  resource_description: string | null;
}

export function fakeFinding(overrides: Partial<FindingMock> & { id: number }): FindingMock {
  return {
    scan_id: 'scn_mockdetail1',
    check_id: 'AWS-S3-01',
    title: 'S3 bucket blocks public access',
    provider: 'aws',
    account_id: 'acct-1',
    region: 'us-east-1',
    resource_id: `bucket-${overrides.id}`,
    status: 'FAIL',
    severity: 'HIGH',
    details: 'No public access block configured',
    resource_description: null,
    ...overrides,
  };
}

/** Routes for a fully mocked scan-details page: GET scan, GET findings (list), nothing else. */
export async function mockScanDetail(
  page: Page,
  scan: ScanDto,
  findings: (url: URL) => { status?: number; body: unknown },
): Promise<void> {
  await page.route(`**/api/scans/${scan.id}`, (route) => route.fulfill(json(scan)));
  await page.route(`**/api/scans/${scan.id}/findings?*`, (route) => {
    const out = findings(new URL(route.request().url()));
    return route.fulfill(json(out.body, out.status ?? 200));
  });
}
