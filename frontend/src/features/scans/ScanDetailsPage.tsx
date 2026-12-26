import {
  useCallback,
  useEffect,
  useLayoutEffect,
  useRef,
  useState,
} from 'react';
import { Link, useParams } from 'react-router';
import type { ScanDetails } from '../../api/types';
import { Icon } from '../../components/Icon';
import { useNow } from '../../hooks/useNow';
import {
  failureAnswer,
  progressAnswer,
  scanNotFound,
  scanNotLoaded,
} from './answer';
import { AnswerBox } from './AnswerBox';
import { CompletedScan } from './CompletedScan';
import { formatDate } from './format';
import { ScanHeader } from './ScanHeader';
import { ScanRecord } from './ScanRecord';
import { useScanDetails } from './useScanDetails';

interface Announcer {
  /** Read a text out once, without moving focus. */
  announce: (text: string) => void;
}
function UnfinishedScan({
  scan,
  lostContactAt,
  announce,
  onReplaced,
}: {
  scan: ScanDetails;
  lostContactAt: Date | null;
  /** Called as this part leaves the page, with whether it had focus. */
  onReplaced: (hadFocus: boolean) => void;
} & Announcer) {
  const content = useRef<HTMLDivElement>(null);
  useLayoutEffect(() => {
    const element = content.current;
    // The elements are still on the page while this cleanup runs.
    return () => onReplaced(!!element?.contains(document.activeElement));
  }, [onReplaced]);
  const now = useNow(scan.status !== 'failed');
  const answer =
    scan.status === 'failed'
      ? failureAnswer(scan)
      : progressAnswer(scan, now, lostContactAt !== null);
  const notice =
    lostContactAt &&
    `Lost contact with ContainerGuard at ${formatDate(lostContactAt, 'time')}. Trying again by itself. What you see below may be out of date.`;
  const spoken = notice ?? answer.announcement ?? answer.heading;
  useEffect(() => announce(spoken), [announce, spoken]);
  return (
    <div ref={content}>
      <ScanHeader scan={scan} />
      {notice && (
        <p className="lost-contact">
          <Icon name="warning" />
          {notice}
        </p>
      )}
      <AnswerBox answer={answer} />
      <details className="record-disclosure">
        <summary>Scan record</summary>
        <ScanRecord scan={scan} />
      </details>
    </div>
  );
}
function PageMessage({
  problem,
  onRetry,
  announce,
}: {
  problem: 'not-found' | 'not-loaded' | null;
  onRetry: () => void;
} & Announcer) {
  const answer = problem === 'not-found' ? scanNotFound : scanNotLoaded;
  const spoken = problem ? answer.heading : 'Loading this scan';
  useEffect(() => announce(spoken), [announce, spoken]);
  return (
    <>
      <h1 className="sr-only">Scan</h1>
      {problem ? (
        <AnswerBox answer={answer} onRetry={onRetry} />
      ) : (
        <p className="busy">
          <span className="pulse" aria-hidden="true" />
          Loading this scan
        </p>
      )}
    </>
  );
}

export function ScanDetailsPage() {
  const { scanId = '' } = useParams();
  const { scan, problem, lostContactAt, retry } = useScanDetails(scanId);
  const [announcement, announce] = useState('');
  const lostFocus = useRef(false);
  const noteReplaced = useCallback((hadFocus: boolean) => {
    lostFocus.current = hadFocus;
  }, []);
  const claimFocus = useCallback(() => {
    const claimed = lostFocus.current;
    lostFocus.current = false;
    return claimed;
  }, []);
  return (
    <div className="scan-page">
      <Link className="back-link" to="/scans">
        Back to scans
      </Link>
      {!scan ? (
        <PageMessage
          problem={problem}
          onRetry={() => {
            // The message with the button makes way for the loading text.
            document.getElementById('main-content')?.focus();
            retry();
          }}
          announce={announce}
        />
      ) : scan.status === 'completed' ? (
        <CompletedScan
          key={scan.scan_id}
          scan={scan}
          announce={announce}
          claimFocus={claimFocus}
        />
      ) : (
        <UnfinishedScan
          key={scan.scan_id}
          scan={scan}
          lostContactAt={lostContactAt}
          announce={announce}
          onReplaced={noteReplaced}
        />
      )}
      <p className="sr-only" role="status">
        {announcement}
      </p>
    </div>
  );
}
