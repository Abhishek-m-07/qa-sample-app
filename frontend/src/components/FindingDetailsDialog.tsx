import { FINDING_FIELDS, type Finding } from '../types';
import { Dialog } from './Dialog';

const LABELS: Record<(typeof FINDING_FIELDS)[number], string> = {
  id: 'ID',
  scan_id: 'Scan ID',
  check_id: 'Check ID',
  title: 'Title',
  provider: 'Provider',
  account_id: 'Account ID',
  region: 'Region',
  resource_id: 'Resource ID',
  status: 'Status',
  severity: 'Severity',
  details: 'Details',
  resource_description: 'Resource description',
};

interface FindingDetailsDialogProps {
  finding: Finding | null;
  onClose: () => void;
}

export function FindingDetailsDialog({ finding, onClose }: FindingDetailsDialogProps) {
  return (
    <Dialog open={finding !== null} onClose={onClose} labelledBy="finding-details-title" className="drawer">
      {finding && (
        <>
          <div className="panel-header">
            <h2 id="finding-details-title">Finding details</h2>
            <button type="button" onClick={onClose}>
              Close
            </button>
          </div>
          <dl className="field-list">
            {FINDING_FIELDS.map((field) => (
              <div key={field} className="field-row">
                <dt>{LABELS[field]}</dt>
                <dd data-testid={`finding-${field}`}>
                  {field === 'resource_description' && finding.resource_description !== null ? (
                    <span dangerouslySetInnerHTML={{ __html: finding.resource_description }} />
                  ) : finding[field] === null ? (
                    <span className="muted">None</span>
                  ) : (
                    String(finding[field])
                  )}
                </dd>
              </div>
            ))}
          </dl>
        </>
      )}
    </Dialog>
  );
}
