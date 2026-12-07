import { useCallback, useEffect, useMemo, useState } from 'react';
import { Link, useParams, useSearchParams } from 'react-router-dom';

import { ApiError, getAccounts, getFindings, getFindingsCsv, getScan } from '../api';
import { useErrorHandler, useSession } from '../auth';
import { FilterSelect } from '../components/FilterSelect';
import { FindingDetailsDialog } from '../components/FindingDetailsDialog';
import {
  formatDateTime,
  formatDuration,
  formatRange,
  formatScore,
  parsePage,
  triggerCsvDownload,
} from '../format';
import {
  FINDINGS_PAGE_SIZE,
  PROVIDER_LABELS,
  PROVIDERS,
  SEVERITIES,
  STATUSES,
  type Account,
  type Finding,
  type FindingFilters,
  type Page,
  type Scan,
} from '../types';

export function ScanDetailPage() {
  const { cred } = useSession();
  const handleError = useErrorHandler();
  const { scanId = '' } = useParams();
  const [scan, setScan] = useState<Scan | null>(null);
  const [scanError, setScanError] = useState<string | null>(null);
  const [notFound, setNotFound] = useState(false);
  const [accounts, setAccounts] = useState<Account[]>([]);
  const [reloadTick, setReloadTick] = useState(0);

  const triggerReload = useCallback(() => setReloadTick((t) => t + 1), []);

  useEffect(() => {
    const controller = new AbortController();
    setScanError(null);
    setNotFound(false);
    getScan(cred, scanId, controller.signal)
      .then((res) => setScan(res))
      .catch((err) => {
        if (err instanceof DOMException && err.name === 'AbortError') {
          return;
        }
        if (err instanceof ApiError && err.status === 404) {
          setNotFound(true);
          return;
        }
        setScanError(handleError(err));
      });
    return () => controller.abort();
  }, [cred, scanId, reloadTick, handleError]);

  useEffect(() => {
    const controller = new AbortController();
    getAccounts(cred, controller.signal)
      .then(setAccounts)
      .catch(() => {
        // accounts lookup is supplementary
      });
    return () => controller.abort();
  }, [cred]);

  useEffect(() => {
    if (scan?.status !== 'RUNNING') {
      return;
    }
    const timer = window.setInterval(triggerReload, 1000);
    return () => window.clearInterval(timer);
  }, [scan?.status, triggerReload]);

  const accountsById = useMemo(
    () => new Map(accounts.map((a) => [a.account_id, a])),
    [accounts],
  );

  if (notFound) {
    return (
      <section>
        <h1>Scan not found</h1>
        <p>This scan does not exist or belongs to another organisation.</p>
        <Link to="/scans">Back to scans</Link>
      </section>
    );
  }

  return (
    <section aria-labelledby="scan-title">
      <Link to="/scans" className="back-link">
        ← All scans
      </Link>
      {!scan && !scanError && <p className="status-text">Loading scan…</p>}
      {scanError && (
        <div className="alert-box" role="alert">
          <span>{scanError}</span>
          <button type="button" onClick={triggerReload}>
            Retry
          </button>
        </div>
      )}
      {scan && (
        <>
          <h1 id="scan-title">Scan started {formatDateTime(scan.started_at)}</h1>
          <p className="scan-meta">
            <span className={`badge badge-${scan.status.toLowerCase()}`}>{scan.status}</span>
            <span>
              {scan.account_ids.length} {scan.account_ids.length === 1 ? 'account' : 'accounts'}
            </span>
            <span>Duration {formatDuration(scan.started_at, scan.finished_at)}</span>
          </p>

          {scan.status === 'RUNNING' && (
            <p className="notice" role="status">
              Scanning accounts… results appear once the scan completes.
            </p>
          )}
          {scan.status === 'FAILED' && (
            <div className="alert-box" role="alert">
              This scan failed before completing. Start a new scan to retry.
            </div>
          )}
          {scan.status === 'COMPLETED' && (
            <>
              <div className="cards">
                <div className="card">
                  <h2>Score</h2>
                  <p className="score" data-testid="scan-score">
                    {formatScore(scan.score)}
                  </p>
                </div>
                <div className="card">
                  <h2>Findings by status</h2>
                  <dl className="counts">
                    {STATUSES.map((st) => (
                      <div key={st}>
                        <dt>{st}</dt>
                        <dd data-testid={`count-${st}`}>{scan.counts[st]}</dd>
                      </div>
                    ))}
                  </dl>
                </div>
                <div className="card">
                  <h2>FAIL by severity</h2>
                  <dl className="counts">
                    {SEVERITIES.map((sev) => (
                      <div key={sev}>
                        <dt>{sev}</dt>
                        <dd data-testid={`fail-${sev}`}>{scan.fail_by_severity[sev]}</dd>
                      </div>
                    ))}
                  </dl>
                </div>
              </div>

              <h2>Score by account</h2>
              <table className="data-table compact" aria-label="Score by account">
                <thead>
                  <tr>
                    <th scope="col">Account</th>
                    <th scope="col">Account ID</th>
                    <th scope="col">Provider</th>
                    <th scope="col">Score</th>
                  </tr>
                </thead>
                <tbody>
                  {scan.account_ids.map((aid) => {
                    const acc = accountsById.get(aid);
                    return (
                      <tr key={aid} data-testid="account-score-row" data-account-id={aid}>
                        <td>{acc?.name ?? aid}</td>
                        <td className="mono">{aid}</td>
                        <td>{acc ? PROVIDER_LABELS[acc.provider] : '—'}</td>
                        <td data-testid="account-score">
                          {formatScore(scan.account_scores[aid] ?? null)}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>

              <FindingsPanel scan={scan} accountsById={accountsById} />
            </>
          )}
        </>
      )}
    </section>
  );
}

function FindingsPanel({ scan, accountsById }: { scan: Scan; accountsById: Map<string, Account> }) {
  const { cred } = useSession();
  const handleError = useErrorHandler();
  const [searchParams, setSearchParams] = useSearchParams();
  const filters: FindingFilters = {
    status: searchParams.get('status') ?? '',
    severity: searchParams.get('severity') ?? '',
    provider: searchParams.get('provider') ?? '',
    account_id: searchParams.get('account_id') ?? '',
  };
  const page = parsePage(searchParams.get('page'));
  const [findings, setFindings] = useState<Page<Finding> | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [selected, setSelected] = useState<Finding | null>(null);
  const [exporting, setExporting] = useState(false);
  const [reloadTick, setReloadTick] = useState(0);

  useEffect(() => {
    const controller = new AbortController();
    setLoading(true);
    setError(null);
    getFindings(cred, scan.id, filters, page, controller.signal)
      .then((res) => {
        setFindings(res);
        setLoading(false);
      })
      .catch((err) => {
        if (!(err instanceof DOMException && err.name === 'AbortError')) {
          setError(handleError(err));
          setLoading(false);
        }
      });
    return () => controller.abort();
  }, [
    cred,
    scan.id,
    filters.status,
    filters.severity,
    filters.provider,
    filters.account_id,
    page,
    reloadTick,
    handleError,
  ]);

  function updateQuery(changes: Record<string, string>) {
    const next = new URLSearchParams(searchParams);
    for (const [k, v] of Object.entries(changes)) {
      if (v) {
        next.set(k, v);
      } else {
        next.delete(k);
      }
    }
    setSearchParams(next, { replace: true });
  }

  async function handleExport() {
    setExporting(true);
    try {
      const blob = await getFindingsCsv(cred, scan.id, filters);
      triggerCsvDownload(blob, `scan-${scan.id}-findings.csv`);
    } catch (err) {
      setError(handleError(err));
    } finally {
      setExporting(false);
    }
  }

  const accountOptions = scan.account_ids.map((id) => ({
    value: id,
    label: accountsById.has(id) ? `${accountsById.get(id)?.name} (${id})` : id,
  }));

  return (
    <section className="findings-section" aria-labelledby="findings-heading">
      <div className="section-header">
        <h2 id="findings-heading">Findings</h2>
        <button type="button" onClick={() => void handleExport()} disabled={exporting}>
          {exporting ? 'Exporting…' : 'Export CSV'}
        </button>
      </div>

      <div className="filters" role="group" aria-label="Filter findings">
        <FilterSelect
          id="filter-status"
          label="Status"
          value={filters.status}
          options={[{ value: '', label: 'All statuses' }, ...STATUSES.map((s) => ({ value: s, label: s }))]}
          onChange={(v) => updateQuery({ status: v, page: '' })}
        />
        <FilterSelect
          id="filter-severity"
          label="Severity"
          value={filters.severity}
          options={[
            { value: '', label: 'All severities' },
            ...SEVERITIES.map((s) => ({ value: s, label: s })),
          ]}
          onChange={(v) => updateQuery({ severity: v, page: '' })}
        />
        <FilterSelect
          id="filter-provider"
          label="Provider"
          value={filters.provider}
          options={[
            { value: '', label: 'All providers' },
            ...PROVIDERS.map((p) => ({ value: p, label: PROVIDER_LABELS[p] })),
          ]}
          onChange={(v) => updateQuery({ provider: v, page: '' })}
        />
        <FilterSelect
          id="filter-account"
          label="Account"
          value={filters.account_id}
          options={[{ value: '', label: 'All accounts' }, ...accountOptions]}
          onChange={(v) => updateQuery({ account_id: v, page: '' })}
        />
      </div>

      {loading && <p className="status-text">Loading findings…</p>}
      {error && (
        <div className="alert-box" role="alert">
          <span>{error}</span>
          <button type="button" onClick={() => setReloadTick((t) => t + 1)}>
            Retry
          </button>
        </div>
      )}
      {findings && (
        <>
          <table className="data-table findings-table" aria-label="Findings">
            <thead>
              <tr>
                <th scope="col">Status</th>
                <th scope="col">Severity</th>
                <th scope="col">Check</th>
                <th scope="col">Provider</th>
                <th scope="col">Account</th>
                <th scope="col">Region</th>
                <th scope="col">Resource</th>
                <th scope="col">Details</th>
                <th scope="col">
                  <span className="visually-hidden">Actions</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {findings.items.length === 0 && (
                <tr>
                  <td colSpan={9} className="empty">
                    No findings match these filters.
                  </td>
                </tr>
              )}
              {findings.items.map((f) => (
                <tr key={f.id} data-testid="finding-row" data-finding-id={f.id}>
                  <td>
                    <span className={`badge badge-${f.status.toLowerCase()}`}>{f.status}</span>
                  </td>
                  <td>{f.severity}</td>
                  <td>
                    <span className="mono">{f.check_id}</span>
                    <div className="subtext">{f.title}</div>
                  </td>
                  <td>{PROVIDER_LABELS[f.provider]}</td>
                  <td className="mono">{f.account_id}</td>
                  <td>{f.region ?? '—'}</td>
                  <td className="mono">{f.resource_id ?? '—'}</td>
                  <td>{f.details}</td>
                  <td>
                    <button
                      type="button"
                      className="link-button"
                      aria-label={`View details of ${f.check_id} for ${f.resource_id ?? f.account_id}`}
                      onClick={() => setSelected(f)}
                    >
                      View
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>

          <div className="pagination">
            <span data-testid="range-text">
              {formatRange(page, FINDINGS_PAGE_SIZE, findings.items.length, findings.total)}
            </span>
            <div className="pager-buttons">
              <button
                type="button"
                disabled={page <= 1}
                onClick={() => updateQuery({ page: page - 1 > 1 ? String(page - 1) : '' })}
              >
                Previous
              </button>
              <button
                type="button"
                disabled={page * FINDINGS_PAGE_SIZE >= findings.total}
                onClick={() => updateQuery({ page: String(page + 1) })}
              >
                Next
              </button>
            </div>
          </div>
        </>
      )}

      <FindingDetailsDialog finding={selected} onClose={() => setSelected(null)} />
    </section>
  );
}
