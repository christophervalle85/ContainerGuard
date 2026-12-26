import { useCallback, useEffect, useRef, useState } from 'react';
import { useSearchParams } from 'react-router';
import { listEvaluations } from '../../api/evaluations';
import { getSbomMetadata } from '../../api/sboms';
import type { EvaluationRecord, ScanDetails } from '../../api/types';
import { Tabs } from '../../components/Tabs';
import { useLoaded } from '../../hooks/useLoaded';
import { useNow } from '../../hooks/useNow';
import {
  checksNotLoadedAnswer,
  loadingChecksAnswer,
  resultAnswer,
  uncheckableAnswer,
} from './answer';
import type { Answer } from './answer';
import { AnswerBox, AnswerText } from './AnswerBox';
import { ChecksPanel } from './ChecksPanel';
import { PackagesPanel } from './PackagesPanel';
import { PolicyPicker, PolicyPickerSpace } from './PolicyPicker';
import {
  describeLateProblem,
  describeOutcome,
  describeProblem,
  isUnverifiable,
  stillCounts,
} from './policyWording';
import { ScanHeader } from './ScanHeader';
import { ScanRecord } from './ScanRecord';
import { SoftwareList } from './SoftwareList';
import { usePolicyCheck } from './usePolicyCheck';
import type { CheckPlace } from './usePolicyCheck';

export function CompletedScan({
  scan,
  announce,
  claimFocus,
}: {
  scan: ScanDetails;
  announce: (text: string) => void;
  /** Whether focus was in the part of the page that this one replaces. */
  claimFocus: () => boolean;
}) {
  const [params, setParams] = useSearchParams();
  const now = useNow(false);
  const box = useRef<HTMLElement>(null);
  /** Read out instead of the answer once a check has started. */
  const [spokenResult, setSpokenResult] = useState<string | null>(null);
  // Counts the checks from the box, because each one moves focus to its result.
  const [boxResults, setBoxResults] = useState(0);
  const checksTab = useRef<HTMLDivElement>(null);
  const tabCheck = useRef<string | null>(null);
  const claimCheckFocus = useCallback((evaluationId: string) => {
    if (tabCheck.current !== evaluationId) return false;
    tabCheck.current = null;
    return true;
  }, []);

  const evaluations = useLoaded(
    useCallback(
      (signal: AbortSignal) => listEvaluations(scan.scan_id, signal),
      [scan.scan_id],
    ),
  );
  const sbom = useLoaded(
    useCallback(
      (signal: AbortSignal) => getSbomMetadata(scan.scan_id, signal),
      [scan.scan_id],
    ),
  );

  const uncheckable = uncheckableAnswer(scan);
  const canCheck =
    !uncheckable && scan.digest !== null && scan.platform !== null;
  async function showResult(
    evaluation: EvaluationRecord,
    place: CheckPlace,
    reloaded?: EvaluationRecord[],
  ) {
    let current = true;
    let all = [...(evaluations.data ?? []), evaluation];
    // The button can be gone after the check, so focus goes to the result.
    if (place !== 'box') tabCheck.current = evaluation.evaluation_id;
    try {
      all = reloaded ?? (await listEvaluations(scan.scan_id));
      evaluations.replace(all);
    } catch {
      // The list with the button makes way for the loading text.
      if (checksTab.current?.contains(document.activeElement))
        checksTab.current.closest<HTMLElement>('[role="tabpanel"]')?.focus();
      // The check is saved, so ask again instead of showing the old list.
      evaluations.retry();
      current = false;
    }
    if (place !== 'box')
      setSpokenResult(
        `${describeOutcome(evaluation, !stillCounts(evaluation, scan, now, all))}, version ${evaluation.version_number}`,
      );
    else if (current) {
      // Focus reads it out.
      setSpokenResult('');
      setBoxResults((count) => count + 1);
    } else {
      setSpokenResult(null);
      box.current?.focus();
    }
  }
  useEffect(() => {
    if (boxResults > 0) box.current?.focus();
  }, [boxResults]);
  useEffect(() => {
    if (claimFocus()) box.current?.focus();
  }, [claimFocus]);
  const check = usePolicyCheck(
    scan,
    evaluations.data ?? [],
    canCheck && evaluations.data !== undefined,
    // Without a new result, an earlier one must not be read out again.
    () => setSpokenResult(''),
    showResult,
  );

  const saved = evaluations.loading ? undefined : evaluations.data;
  let answer = uncheckable;
  /** The answer that offers the policies, while they load. */
  let coming: Answer | undefined;
  if (!answer) {
    if (evaluations.failed) answer = checksNotLoadedAnswer(scan);
    else if (!saved) answer = loadingChecksAnswer(scan);
    else {
      answer = resultAnswer(
        scan,
        saved,
        // Only a list that was loaded can be empty.
        check.policies?.length !== 0,
        now,
      );
      if (answer.pickPolicy && check.loading) {
        coming = answer;
        answer = loadingChecksAnswer(scan);
      }
    }
  }

  const spoken = answer.announcement ?? answer.heading;
  const checkingInTab = check.checking !== null && check.checking !== 'box';
  useEffect(() => {
    if (checkingInTab) announce('Checking');
    else announce(spokenResult ?? spoken);
  }, [announce, checkingInTab, spokenResult, spoken]);

  // Without a recognised package there is no list of vulnerabilities to trust.
  const listed =
    !!scan.vulnerabilities?.total ||
    (scan.package_count !== 0 && !isUnverifiable(scan));
  const tabs = [
    {
      id: 'vulnerabilities',
      label: 'Vulnerabilities',
      panel: <PackagesPanel scan={scan} />,
      available: listed || scan.mock,
    },
    {
      id: 'checks',
      label: 'Policy checks',
      panel: (
        <div ref={checksTab}>
          <ChecksPanel
            scan={scan}
            now={now}
            evaluations={saved}
            notLoaded={evaluations.failed}
            onRetry={evaluations.retry}
            check={canCheck ? check : null}
            claimFocus={claimCheckFocus}
          />
        </div>
      ),
      // A sample can't be checked.
      available: !scan.mock,
    },
    {
      id: 'details',
      label: 'Details',
      panel: (
        <>
          <SoftwareList
            scan={scan}
            sbom={sbom.data}
            notLoaded={sbom.failed}
            onRetry={sbom.retry}
          />
          <section className="panel">
            <h2>Scan record</h2>
            <ScanRecord scan={scan} sbom={sbom.data} />
          </section>
        </>
      ),
      available: true,
    },
  ].filter((tab) => tab.available);
  const selected =
    tabs.find((tab) => tab.id === params.get('tab'))?.id ?? tabs[0].id;

  // In a hidden tab, nobody hears the message next to the button.
  const [lastFailed, setLastFailed] = useState(check.failed);
  if (check.failed !== lastFailed) {
    setLastFailed(check.failed);
    if (check.failed && check.failed.place !== 'box' && selected !== 'checks') {
      const late = check.failed.place === 'tab' && check.lateFailure('tab');
      setSpokenResult(
        late
          ? describeLateProblem(late)
          : describeProblem(check.failed.failure),
      );
    }
  }

  return (
    <>
      <ScanHeader
        scan={scan}
        scanAgain={!scan.mock && answer.action?.label !== 'Scan again'}
      />
      <AnswerBox
        ref={box}
        answer={answer}
        onRetry={() => {
          // Focus stays in the box, which also has the result.
          tabCheck.current = null;
          setSpokenResult(null);
          evaluations.retry();
        }}
        check={check}
        space={
          coming && (
            <>
              <AnswerText answer={coming} />
              <PolicyPickerSpace />
            </>
          )
        }
      >
        {answer.pickPolicy && (
          <PolicyPicker
            check={check}
            scan={scan}
            now={now}
            evaluations={saved ?? []}
            place="box"
            label="Policy"
          />
        )}
      </AnswerBox>
      <Tabs
        label="Scan sections"
        tabs={tabs}
        selected={selected}
        onSelect={(id, byKeyboard) =>
          setParams(
            (previous) => {
              const next = new URLSearchParams(previous);
              if (id === tabs[0].id) next.delete('tab');
              else next.set('tab', id);
              return next;
            },
            // Arrow keys pass over tabs, so they don't fill the history.
            { replace: byKeyboard },
          )
        }
      />
    </>
  );
}
