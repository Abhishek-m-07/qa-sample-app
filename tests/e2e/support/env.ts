/**
 * Environment access. Everything comes from environment variables (CI exports them; locally they are read from
 * the gitignored qa.env by playwright.config.ts). Nothing is hardcoded in test code.
 */

export type Who = 'acmeAdmin' | 'acmeViewer' | 'globexAdmin' | 'globexViewer';

export interface Account {
  who: Who;
  key: string;
  email: string;
  password: string;
  totpSecret: string;
  orgId: string;
  orgName: string;
  role: 'admin' | 'viewer';
}

function required(name: string): string {
  const value = process.env[name];
  if (!value) {
    throw new Error(`Missing environment variable ${name}. Copy qa.env.example to qa.env (see README).`);
  }
  return value;
}

function account(who: Who, prefix: string, orgId: string, orgName: string, role: 'admin' | 'viewer'): Account {
  return {
    who,
    key: required(`${prefix}_KEY`),
    email: required(`${prefix}_EMAIL`),
    password: required(`${prefix}_PASSWORD`),
    totpSecret: required(`${prefix}_TOTP_SECRET`),
    orgId,
    orgName,
    role,
  };
}

let cache: Record<Who, Account> | undefined;

export function accounts(): Record<Who, Account> {
  cache ??= {
    acmeAdmin: account('acmeAdmin', 'ACME_ADMIN', 'org_acme', 'Org Acme', 'admin'),
    acmeViewer: account('acmeViewer', 'ACME_VIEWER', 'org_acme', 'Org Acme', 'viewer'),
    globexAdmin: account('globexAdmin', 'GLOBEX_ADMIN', 'org_globex', 'Org Globex', 'admin'),
    globexViewer: account('globexViewer', 'GLOBEX_VIEWER', 'org_globex', 'Org Globex', 'viewer'),
  };
  return cache;
}

export const apiBaseUrl = (): string => (process.env.API_BASE_URL ?? 'http://127.0.0.1:8000').replace(/\/$/, '');

/** Key under which the SUT keeps the session in sessionStorage (observed from the app's behaviour). */
export const SESSION_STORAGE_KEY = 'mini-gauntlet.session';

export const ACME_ACCOUNT_COUNT = 4;
export const ACME_GCP_ACCOUNT = 'acme-gcp-platform';
export const ACME_PROD_ACCOUNT = '445566778899';
