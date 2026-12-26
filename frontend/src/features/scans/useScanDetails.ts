import { useCallback, useEffect, useState } from 'react';
import { ApiError } from '../../api/client';
import { getScan } from '../../api/scans';
import type { ScanDetails } from '../../api/types';

interface Snapshot {
  scanId: string;
  scan: ScanDetails | null;
  problem: 'not-found' | 'not-loaded' | null;
  lostContactAt: Date | null;
}
function isFinished(scan: ScanDetails) {
  return scan.status === 'completed' || scan.status === 'failed';
}
/** Most scans end within a minute, so checks slow down after that. */
export function pollDelay(watchedMs: number) {
  if (watchedMs < 60_000) return 3_000;
  if (watchedMs < 5 * 60_000) return 5_000;
  if (watchedMs < 30 * 60_000) return 15_000;
  return 60_000;
}

/** Load a scan and follow it until it finishes. Pauses while the tab is hidden. */
export function useScanDetails(scanId: string) {
  const [snapshot, setSnapshot] = useState<Snapshot | null>(null);
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    const startedAt = Date.now();
    let stopped = false;
    let loaded = false;
    let controller: AbortController | null = null;
    let timer: ReturnType<typeof setTimeout> | undefined;

    function cancelPending() {
      clearTimeout(timer);
      controller?.abort();
      controller = null;
    }
    function checkLater() {
      timer = setTimeout(() => void check(), pollDelay(Date.now() - startedAt));
    }
    async function check() {
      if (stopped || document.visibilityState === 'hidden') return;
      cancelPending();
      const current = new AbortController();
      controller = current;
      try {
        const scan = await getScan(scanId, current.signal);
        if (stopped || controller !== current) return;
        controller = null;
        loaded = true;
        setSnapshot({ scanId, scan, problem: null, lostContactAt: null });
        if (isFinished(scan)) stopped = true;
        else checkLater();
      } catch (error) {
        if (stopped || controller !== current) return;
        controller = null;
        // The API answers 422 when the address holds no valid scan ID.
        const notFound =
          error instanceof ApiError &&
          (error.status === 404 || error.status === 422);
        if (notFound || !loaded) {
          stopped = true;
          setSnapshot({
            scanId,
            scan: null,
            problem: notFound ? 'not-found' : 'not-loaded',
            lostContactAt: null,
          });
          return;
        }
        setSnapshot(
          (previous) =>
            previous && {
              ...previous,
              lostContactAt: previous.lostContactAt ?? new Date(),
            },
        );
        checkLater();
      }
    }
    function visibilityChanged() {
      if (stopped) return;
      if (document.visibilityState === 'hidden') cancelPending();
      else void check();
    }
    document.addEventListener('visibilitychange', visibilityChanged);
    void check();
    return () => {
      stopped = true;
      cancelPending();
      document.removeEventListener('visibilitychange', visibilityChanged);
    };
  }, [scanId, attempt]);

  const retry = useCallback(() => {
    setSnapshot(null);
    setAttempt((value) => value + 1);
  }, []);
  // Never carry one scan's record over to another.
  const current = snapshot?.scanId === scanId ? snapshot : null;
  return {
    scan: current?.scan ?? null,
    problem: current?.problem ?? null,
    lostContactAt: current?.lostContactAt ?? null,
    retry,
  };
}
