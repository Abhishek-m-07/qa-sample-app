const dateTimeFmt = new Intl.DateTimeFormat(undefined, {
  dateStyle: 'medium',
  timeStyle: 'long',
});

export function formatDateTime(iso: string): string {
  return dateTimeFmt.format(new Date(iso));
}

export function formatDuration(startedAt: string, finishedAt: string | null): string {
  if (!finishedAt) {
    return '—';
  }
  const secs = Math.max(0, (Date.parse(finishedAt) - Date.parse(startedAt)) / 1000);
  if (secs < 60) {
    return `${secs.toFixed(1)} s`;
  }
  const mins = Math.floor(secs / 60);
  return `${mins} min ${Math.round(secs - mins * 60)} s`;
}

export function formatScore(score: number | null): string {
  return score === null ? 'N/A' : score.toFixed(1);
}

export function formatRange(page: number, pageSize: number, count: number, total: number): string {
  if (count === 0) {
    return `Showing 0 of ${total}`;
  }
  const start = (page - 1) * pageSize + 1;
  return `Showing ${start}–${start + count - 1} of ${total}`;
}

export function parsePage(value: string | null): number {
  const num = Number(value);
  return Number.isInteger(num) && num >= 1 ? num : 1;
}

export function triggerCsvDownload(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.append(link);
  link.click();
  link.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}
