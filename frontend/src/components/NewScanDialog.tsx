import { useEffect, useState } from 'react';

import { getAccounts, startScan } from '../api';
import { useErrorHandler, useSession } from '../auth';
import { PROVIDER_LABELS, type Account } from '../types';
import { Dialog } from './Dialog';

interface NewScanDialogProps {
  open: boolean;
  onClose: () => void;
  onStarted: () => void;
}

export function NewScanDialog({ open, onClose, onStarted }: NewScanDialogProps) {
  return (
    <Dialog open={open} onClose={onClose} labelledBy="new-scan-title">
      <NewScanForm onClose={onClose} onStarted={onStarted} />
    </Dialog>
  );
}

function NewScanForm({ onClose, onStarted }: Omit<NewScanDialogProps, 'open'>) {
  const { cred } = useSession();
  const handleError = useErrorHandler();
  const [accounts, setAccounts] = useState<Account[]>([]);
  const [loading, setLoading] = useState(true);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const controller = new AbortController();
    setLoading(true);
    setError(null);
    getAccounts(cred, controller.signal)
      .then((list) => {
        setAccounts(list);
        setSelected(new Set(list.map((a) => a.account_id)));
      })
      .catch((err) => {
        if (!(err instanceof DOMException && err.name === 'AbortError')) {
          setError(handleError(err));
        }
      })
      .finally(() => setLoading(false));
    return () => controller.abort();
  }, [cred, handleError]);

  function toggleAccount(id: string, checked: boolean) {
    setSelected((prev) => {
      const next = new Set(prev);
      if (checked) {
        next.add(id);
      } else {
        next.delete(id);
      }
      return next;
    });
  }

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    const ids = accounts.map((a) => a.account_id).filter((id) => selected.has(id));
    setSubmitting(true);
    setError(null);
    try {
      await startScan(cred, ids);
      onStarted();
    } catch (err) {
      setError(handleError(err));
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <form onSubmit={(e) => void handleSubmit(e)}>
      <h2 id="new-scan-title">New scan</h2>
      {loading && <p className="muted">Loading accounts…</p>}
      {!loading && accounts.length > 0 && (
        <fieldset className="account-list">
          <legend>Accounts to scan</legend>
          {accounts.map((acc) => (
            <label key={acc.account_id} className="checkbox-row">
              <input
                type="checkbox"
                checked={selected.has(acc.account_id)}
                onChange={(e) => toggleAccount(acc.account_id, e.target.checked)}
              />
              <span>
                <strong>{acc.name}</strong>{' '}
                <span className="muted">
                  {PROVIDER_LABELS[acc.provider]} · {acc.account_id}
                </span>
              </span>
            </label>
          ))}
        </fieldset>
      )}
      {error && (
        <p className="alert-error" role="alert">
          {error}
        </p>
      )}
      <div className="dialog-actions">
        <button type="button" onClick={onClose}>
          Cancel
        </button>
        <button type="submit" className="primary" disabled={selected.size === 0 || submitting}>
          Start
        </button>
      </div>
    </form>
  );
}
