import { useId, useState } from 'react';
import type { FindingFilters } from '../../api/scans';
import type { PackageRecord } from '../../api/types';
import { Icon } from '../../components/Icon';
import { formatNumber, severities } from './format';
import { PackageFindings } from './PackageFindings';
import { describeFix, packageNotes } from './packageWording';

export function PackageRow({
  scanId,
  item,
  filters,
}: {
  scanId: string;
  item: PackageRecord;
  filters: FindingFilters;
}) {
  const findingsId = useId();
  const [open, setOpen] = useState(false);
  const fix = describeFix(item, !!(filters.severity || filters.hasFix));
  return (
    <>
      <tr className={open ? 'is-open' : undefined}>
        <td>
          <button
            type="button"
            className="package-toggle"
            aria-expanded={open}
            aria-controls={open ? findingsId : undefined}
            onClick={() => setOpen(!open)}
          >
            <Icon name="chevron" />
            <span>
              <strong>{item.package_name}</strong>{' '}
              <small>Installed: {item.installed_version}</small>
            </span>
          </button>
        </td>
        <td>
          <div className="severity-counts">
            {severities.map(
              ({ value, label }) =>
                item.counts[value] > 0 && (
                  <span
                    key={value}
                    className={`severity-label severity-${value.toLowerCase()}`}
                  >
                    {formatNumber(item.counts[value])} {label.toLowerCase()}
                  </span>
                ),
            )}
          </div>
        </td>
        <td>
          <div className="fix">
            {fix ? (
              <>
                <span className="phone-label">Fix: </span>
                {fix.version} <small>{fix.note}</small>
              </>
            ) : (
              <span className="muted">No fix available</span>
            )}
          </div>
        </td>
      </tr>
      {open && (
        <tr className="package-details" id={findingsId}>
          <td colSpan={3} tabIndex={-1}>
            {packageNotes(item).map((note) => (
              <p className="package-note" key={note}>
                {note}
              </p>
            ))}
            <PackageFindings
              // The filters are part of what is listed.
              key={JSON.stringify(filters)}
              scanId={scanId}
              item={item}
              filters={filters}
            />
          </td>
        </tr>
      )}
    </>
  );
}
