import { useCallback, useEffect, useState } from 'react';

type Load<T> = (signal: AbortSignal) => Promise<T>;
interface Settled<T> {
  load: Load<T>;
  attempt: number;
  data?: T;
  failed: boolean;
}
/**
 * Load data again whenever `load` changes; memoize it in the caller. The last
 * data stays available while newer data loads. Null means nothing to load.
 */
export function useLoaded<T>(load: Load<T> | null) {
  const [attempt, setAttempt] = useState(0);
  const [settled, setSettled] = useState<Settled<T> | null>(null);
  useEffect(() => {
    if (!load) return;
    let active = true;
    const controller = new AbortController();
    load(controller.signal).then(
      (data) => {
        if (active) setSettled({ load, attempt, data, failed: false });
      },
      () => {
        if (active)
          setSettled((previous) => ({
            load,
            attempt,
            data: previous?.data,
            failed: true,
          }));
      },
    );
    return () => {
      active = false;
      controller.abort();
    };
  }, [load, attempt]);
  const retry = useCallback(() => setAttempt((value) => value + 1), []);
  const replace = useCallback(
    (data: T) => setSettled((previous) => previous && { ...previous, data }),
    [],
  );
  const current = settled?.load === load && settled?.attempt === attempt;
  return {
    data: settled?.data,
    loading: load !== null && !current,
    failed: current && settled.failed,
    retry,
    replace,
  };
}
