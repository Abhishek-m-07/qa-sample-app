import { useState } from 'react';

import { ApiError, deleteScan } from '../api';
import { useErrorHandler, useSession } from '../auth';
import { formatDateTime } from '../format';
import type { Scan } from '../types';
import { Dialog } from './Dialog';

interface DeleteScanDialogProps {
  scan: Scan | null;
  onClose: () => void;
  onDeleted: () => void;
}

export function DeleteScanDialog({ scan, onClose, onDeleted }: DeleteScanDialogProps) {
  return (
    <Dialog open={scan !== null} onClose={onClose} labelledBy="delete-scan-title">
      {scan && <DeleteScanBody scan={scan} onDeleted={onDeleted} />}
    </Dialog>
  );
}

function DeleteScanBody({ scan, onDeleted }: { scan: Scan; onDeleted: () => void }) {
  const { cred } = useSession();
  const handleError = useErrorHandler();
  const [deleting, setDeleting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function confirmDelete() {
    setDeleting(true);
    setError(null);
    try {
      await deleteScan(cred, scan.id);
      onDeleted();
    } catch (err) {
      if (err instanceof ApiError && err.status === 404) {
        onDeleted();
        return;
      }
      setError(handleError(err));
    } finally {
      setDeleting(false);
    }
  }

  return (
    <div>
      <h2 id="delete-scan-title">Delete scan?</h2>
      <p>
        The scan started {formatDateTime(scan.started_at)} and its findings will be permanently
        removed.
      </p>
      {error && (
        <p className="alert-error" role="alert">
          {error}
        </p>
      )}
      <div className="dialog-actions">
        <button type="button" onClick={() => void confirmDelete()} disabled={deleting}>
          Cancel
        </button>
        <button
          type="button"
          className="danger"
          onClick={() => void confirmDelete()}
          disabled={deleting}
        >
          Delete
        </button>
      </div>
    </div>
  );
}
