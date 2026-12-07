export type Provider = 'aws' | 'azure' | 'gcp';
export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
export type FindingStatus = 'PASS' | 'FAIL' | 'CANNOT_SCAN';
export type ScanStatus = 'RUNNING' | 'COMPLETED' | 'FAILED';
export type Role = 'admin' | 'viewer';

export interface UserProfile {
  org_id: string;
  org_name: string;
  role: Role;
  email: string;
}

export interface Account {
  account_id: string;
  provider: Provider;
  name: string;
}

export interface Scan {
  id: string;
  status: ScanStatus;
  started_at: string;
  finished_at: string | null;
  account_ids: string[];
  counts: Record<FindingStatus, number>;
  fail_by_severity: Record<Severity, number>;
  score: number | null;
  account_scores: Record<string, number | null>;
}

export interface Finding {
  id: number;
  scan_id: string;
  check_id: string;
  title: string;
  provider: Provider;
  account_id: string;
  region: string | null;
  resource_id: string | null;
  status: FindingStatus;
  severity: Severity;
  details: string;
  resource_description: string | null;
}

export interface Page<T> {
  items: T[];
  total: number;
  page: number;
  page_size: number;
}

export interface FindingFilters {
  status: string;
  severity: string;
  provider: string;
  account_id: string;
}

export const STATUSES: FindingStatus[] = ['FAIL', 'CANNOT_SCAN', 'PASS'];
export const SEVERITIES: Severity[] = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];
export const PROVIDERS: Provider[] = ['aws', 'azure', 'gcp'];
export const PROVIDER_LABELS: Record<Provider, string> = {
  aws: 'AWS',
  azure: 'Azure',
  gcp: 'Google Cloud',
};

export const FINDING_FIELDS = [
  'id',
  'scan_id',
  'check_id',
  'title',
  'provider',
  'account_id',
  'region',
  'resource_id',
  'status',
  'severity',
  'details',
  'resource_description',
] as const satisfies readonly (keyof Finding)[];

export const FINDINGS_PAGE_SIZE = 25;
export const SCANS_PAGE_SIZE = 20;
