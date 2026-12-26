import { useEffect, useId, useRef, useState } from 'react';
import type { EvaluationRecord, ScanDetails } from '../../api/types';
import { Icon } from '../../components/Icon';
import { Trouble } from '../../components/Trouble';
import { CheckButton, CheckProblem } from './CheckButton';
import { PolicyPicker } from './PolicyPicker';
import { outcomeLook } from './outcomeLook';
import {
  describeOutcome,
  describeScanAge,
  hasNewerVersion,
  isOldScan,
  isOlderRulesPass,
  hasNoAnswer,
  stillCounts,
} from './policyWording';
import { RuleTable } from './RuleTable';
import { Timestamp } from './Timestamp';
import type { PolicyCheck } from './usePolicyCheck';

function Check({
  evaluation,
  olderRules,
  past,
  dataInDoubt,
  scanAge,
  first,
  check,
  claimFocus,
}: {
  evaluation: EvaluationRecord;
  olderRules: boolean;
  /** It no longer counts, because of a newer check or the scan itself. */
  past: boolean;
  /** The scan is old or couldn’t be verified, so no rule is green either. */
  dataInDoubt: boolean;
  /** Undefined for a recent scan. */
  scanAge: string | undefined;
  first: boolean;
  check: PolicyCheck | null;
  /** Whether this is the result of a check that was started in this tab. */
  claimFocus: (evaluationId: string) => boolean;
}) {
  const id = useId();
  const rulesId = `${id}-rules`;
  const titleId = `${id}-title`;
  const title = useRef<HTMLHeadingElement>(null);
  useEffect(() => {
    if (claimFocus(evaluation.evaluation_id)) title.current?.focus();
  }, [claimFocus, evaluation.evaluation_id]);
  // A newer check can take the first place, so only the user's choice is kept.
  const [chosen, setChosen] = useState(false);
  const open = first || chosen;
  // An old answer still counts for its own version, until the newest is checked.
  const recheck = evaluation.current &&
    check &&
    hasNewerVersion(evaluation) && {
      check,
      versionId: evaluation.latest_policy_version_id,
      place: 'saved' as const,
    };
  const hasRules = evaluation.rules.length > 0 && !olderRules;
  return (
    <li>
      <h2 className="check-title" id={titleId} ref={title} tabIndex={-1}>
        <Icon {...outcomeLook(evaluation, past)} />
        <span>
          {describeOutcome(evaluation, past)}
          {recheck && (
            <>
              {' '}
              <span className="tag">A newer version exists</span>
            </>
          )}
          {olderRules && (
            <>
              {' '}
              <span className="tag">Made under older rules</span>
            </>
          )}
        </span>
      </h2>
      <p>
        Version {evaluation.version_number}, checked{' '}
        <Timestamp value={evaluation.created_at} />
        {scanAge && `, ${scanAge}`}
      </p>
      {recheck && (
        <div className="recheck">
          <CheckButton
            {...recheck}
            label={`Check version ${evaluation.latest_version_number}`}
            describedBy={titleId}
          />
          <CheckProblem {...recheck} />
        </div>
      )}
      {olderRules && (
        <p className="foot">
          Back then, an image with no recognised packages could pass. Don’t rely
          on this result.
        </p>
      )}
      {evaluation.outcome === 'error' && (
        <p className="foot">
          The saved scan data couldn’t be verified, so this is neither a pass
          nor a fail. Scan the image again to get an answer.
        </p>
      )}
      {evaluation.outcome === 'nothing_to_check' && (
        <p className="foot">
          The scanner recognised no packages in this image, so this is neither a
          pass nor a fail.
        </p>
      )}
      {hasRules && !first && (
        <button
          type="button"
          className="show-rules"
          aria-expanded={open}
          aria-controls={rulesId}
          onClick={() => setChosen(!chosen)}
        >
          {open ? 'Hide each rule' : 'Show each rule'}
        </button>
      )}
      {hasRules && (
        <div id={rulesId} hidden={!open}>
          <RuleTable evaluation={evaluation} past={past || dataInDoubt} />
        </div>
      )}
    </li>
  );
}

export function ChecksPanel({
  scan,
  now,
  evaluations,
  notLoaded,
  onRetry,
  check,
  claimFocus,
}: {
  scan: ScanDetails;
  now: number;
  /** Undefined until they are loaded. */
  evaluations: EvaluationRecord[] | undefined;
  notLoaded: boolean;
  onRetry: () => void;
  /** Null when no policy can give an answer for this scan. */
  check: PolicyCheck | null;
  claimFocus: (evaluationId: string) => boolean;
}) {
  if (notLoaded)
    return (
      <Trouble
        title="Couldn’t load the policy checks"
        detail="Saved checks aren’t affected."
        onRetry={onRetry}
      />
    );
  if (!evaluations)
    return (
      <p className="busy">
        <span className="pulse" aria-hidden="true" />
        Loading the policy checks
      </p>
    );
  const picker =
    check !== null && !check.loading && (check.policy || check.notLoaded);
  return (
    <div className={picker ? 'panel two' : 'panel'}>
      {evaluations.length === 0 ? (
        <p className="quiet">
          <strong>No policy checks yet</strong>
          {check && <span>Each check you run is saved here.</span>}
        </p>
      ) : (
        <ul className="checks">
          {evaluations.map((evaluation, index) => (
            <Check
              key={evaluation.evaluation_id}
              evaluation={evaluation}
              olderRules={isOlderRulesPass(evaluation, scan)}
              past={!stillCounts(evaluation, scan, now, evaluations)}
              dataInDoubt={isOldScan(scan, now) || hasNoAnswer(evaluations)}
              scanAge={
                isOldScan(scan, now) ? describeScanAge(scan, now) : undefined
              }
              first={index === 0}
              check={check}
              claimFocus={claimFocus}
            />
          ))}
        </ul>
      )}
      {picker && (
        <PolicyPicker
          check={check}
          scan={scan}
          now={now}
          evaluations={evaluations}
          place="tab"
          label={
            evaluations.length === 0
              ? 'Check against a policy'
              : 'Check against another policy'
          }
          showVersion={evaluations.length > 0}
        />
      )}
    </div>
  );
}
