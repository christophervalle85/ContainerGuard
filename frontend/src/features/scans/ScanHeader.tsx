import { Link } from 'react-router';
import type { ScanDetails } from '../../api/types';
import { scanFormPath, shortImageName } from './reference';
import { Timestamp } from './Timestamp';

export function ScanHeader({
  scan,
  scanAgain = false,
}: {
  scan: ScanDetails;
  scanAgain?: boolean;
}) {
  const label =
    scan.status === 'completed'
      ? 'Scanned'
      : scan.status === 'failed'
        ? 'Tried'
        : 'Submitted';
  return (
    <div className="scan-title">
      <div>
        <h1>{shortImageName(scan.image_reference)}</h1>
        <p className="scan-line">
          <span className="detail-image">{scan.image_reference}</span>
          <span>
            {label} <Timestamp value={scan.completed_at ?? scan.created_at} />
          </span>
        </p>
      </div>
      {scanAgain && (
        <Link
          className="button-secondary link-button"
          to={scanFormPath(scan.image_reference)}
        >
          Scan again
        </Link>
      )}
    </div>
  );
}
