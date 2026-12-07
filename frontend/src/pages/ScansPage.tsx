import { useCallback, useEffect, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';

import { getScans } from '../api';
import { useErrorHandler, useSession } from '../auth';
import { getCachedScans, setCachedScans } from '../cache';
import { DeleteScanDialog } from '../components/DeleteScanDialog';
import { NewScanDialog } from '../components/NewScanDialog';
import { formatDateTime, formatDuration, formatRange, formatScore, parsePage } from '../format';
import { SCANS_PAGE_SIZE, type Page, type Scan } from '../types';

export function ScansPage() {
  const { cred, profile } = useSession();
  const handleError = useErrorHandler();
  const [searchParams, setSearchParams] = useSearchParams();
  const page = parsePage(searchParams.get('page'));
  const [data, setData] = useState<Page<Scan> | null>(() => getCachedScans());
  const [loading, setLoading] = useState(() => getCachedScans() === null);
  const [error, setError] = useState<string | null>(null);
  const [reloadTick, setReloadTick] = useState(0);
  const [newOpen, setNewOpen] = useState(false);
  const [toDelete, setToDelete] = useState<Scan | null>(null);

  const triggerReload = useCallback(() => setReloadTick((t) => t + 1), []);

  useEffect(() => {
    const controller = new AbortController();
    setError(null);
    if (!data) {
      setLoading(true);
    }
    getScans(cred, page, controller.signal)
      .then((res) => {
        setCachedScans(res);
        setData(res);
        setLoading(false);
      })
      .catch((err) => {
        if (!(err instanceof DOMException && err.name === 'AbortError')) {
          setError(handleError(err));
          setLoading(false);
        }
      });
    return () => controller.abort();
  }, [cred, page, reloadTick, handleError]);

  const hasRunning = Boolean(data?.items.some((s) => s.status === 'RUNNING'));
  useEffect(() => {
    if (!hasRunning) {
      return;
    }
    const timer = window.setInterval(triggerReload, 1000);
    return () => window.clearInterval(timer);
  }, [hasRunning, triggerReload]);

  function changePage(next: number) {
    setSearchParams(next > 1 ? { page: String(next) } : {});
  }

  function handleStarted() {
    setNewOpen(false);
    if (page === 1) {
      triggerReload();
    } else {
      changePage(1);
    }
  }

  return (
    <section aria-labelledby="scans-heading">
      <div className="page-header">
        <div>
          <h1 id="scans-heading">Scans</h1>
          <p className="muted">
            {profile.org_name} · Role: <strong>{profile.role}</strong>
          </p>
        </div>
        <button
          type="button"
          className="primary"
          disabled={profile.role !== 'admin'}
          onClick={() => setNewOpen(true)}
        >
          New scan
        </button>
      </div>

      {loading && <p className="status-text">Loading scans…</p>}
      {error && (
        <div className="alert-box" role="alert">
          <span>{error}</span>
          <button type="button" onClick={triggerReload}>
            Retry
          </button>
        </div>
      )}
      {data && data.total === 0 && (
        <p className="empty">No scans yet. Start one with New scan.</p>
      )}
      {data && data.total > 0 && (
        <>
          <table className="data-table" aria-label="Scans">
            <thead>
              <tr>
                <th scope="col">Started</th>
                <th scope="col">Status</th>
                <th scope="col">Accounts</th>
                <th scope="col">Duration</th>
                <th scope="col">Score</th>
                <th scope="col">
                  <span className="visually-hidden">Actions</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {data.items.map((scan) => (
                <tr key={scan.id} data-testid="scan-row" data-scan-id={scan.id}>
                  <td>
                    <Link to={`/scans/${scan.id}`}>{formatDateTime(scan.started_at)}</Link>
                  </td>
                  <td>
                    <span className={`badge badge-${scan.status.toLowerCase()}`}>{scan.status}</span>
                  </td>
                  <td>{scan.account_ids.length}</td>
                  <td>{formatDuration(scan.started_at, scan.finished_at)}</td>
                  <td>{formatScore(scan.score)}</td>
                  <td className="actions">
                    <button
                      type="button"
                      className="danger-quiet"
                      disabled={scan.status === 'RUNNING'}
                      aria-label={`Delete scan started ${formatDateTime(scan.started_at)}`}
                      onClick={() => setToDelete(scan)}
                    >
                      Delete
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>

          <div className="pagination">
            <span data-testid="scans-range">
              {formatRange(page, SCANS_PAGE_SIZE, data.items.length, data.total)}
            </span>
            <div className="pager-buttons">
              <button type="button" disabled={page <= 1} onClick={() => changePage(page - 1)}>
                Previous
              </button>
              <button
                type="button"
                disabled={page * SCANS_PAGE_SIZE >= data.total}
                onClick={() => changePage(page + 1)}
              >
                Next
              </button>
            </div>
          </div>
        </>
      )}

      <NewScanDialog open={newOpen} onClose={() => setNewOpen(false)} onStarted={handleStarted} />
      <DeleteScanDialog
        scan={toDelete}
        onClose={() => setToDelete(null)}
        onDeleted={() => {
          setToDelete(null);
          triggerReload();
        }}
      />
    </section>
  );
}
