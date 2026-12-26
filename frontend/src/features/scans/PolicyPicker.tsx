import { useId } from 'react';
import type { EvaluationRecord, ScanDetails } from '../../api/types';
import { Icon } from '../../components/Icon';
import { Trouble } from '../../components/Trouble';
import { CheckButton, CheckProblem, LateProblem } from './CheckButton';
import { outcomeLook } from './outcomeLook';
import { describeRules, describeSaved, stillCounts } from './policyWording';
import type { PolicyCheck } from './usePolicyCheck';

const longestRules = describeRules({
  max_critical: 1000,
  max_high: 1000,
  require_sbom: true,
  unknown_severity_action: 'fail',
});
/** It has room for long rules, so that nothing moves when they change. */
function Rules({ id, children }: { id?: string; children?: string }) {
  return (
    <p className="field-help rules">
      <span id={id}>{children}</span>
      <span className="room" aria-hidden="true">
        {longestRules}
      </span>
    </p>
  );
}

export function PolicyPicker({
  check,
  scan,
  now,
  evaluations,
  place,
  label,
}: {
  check: PolicyCheck;
  scan: ScanDetails;
  now: number;
  /** All saved checks of the scan. */
  evaluations: EvaluationRecord[];
  place: 'box' | 'tab';
  label: string;
}) {
  const id = useId();
  const { policies, policy, versions, version } = check;
  const late = <LateProblem check={check} place={place} />;
  if (check.notLoaded)
    return (
      <Trouble
        title="Couldn’t load your policies"
        detail="You can still see the vulnerabilities."
        onRetry={check.retry}
      >
        {late}
      </Trouble>
    );
  if (!policies || !policy) return null;

  const inTab = place === 'tab';
  const policyMenu = (
    <div className="field policy-field">
      <label htmlFor={`${id}-policy`}>{label}</label>
      <select
        id={`${id}-policy`}
        value={policy.policy_id}
        onChange={(event) => check.choosePolicy(event.target.value)}
      >
        {policies.map((item) => (
          <option key={item.policy_id} value={item.policy_id}>
            {item.name}
          </option>
        ))}
      </select>
    </div>
  );
  // Always there, so that nothing moves when another policy is chosen.
  const versionMenu = (
    <div className="field">
      <label htmlFor={`${id}-version`}>Version</label>
      <select
        id={`${id}-version`}
        value={version?.policy_version_id}
        onChange={(event) => check.chooseVersion(event.target.value)}
      >
        {!version && <option>Loading</option>}
        {versions.map((item, index) => (
          <option key={item.policy_version_id} value={item.policy_version_id}>
            Version {item.version_number}
            {index === 0 && versions.length > 1 ? ' (newest)' : ''}
          </option>
        ))}
      </select>
    </div>
  );
  const help = (
    <Rules id={`${id}-help`}>
      {version ? describeRules(version.rules) : 'Loading this policy’s rules'}
    </Rules>
  );
  const target = { check, versionId: version?.policy_version_id, place };
  const saved = check.checking === null ? check.alreadySaved : undefined;
  const past = !!saved && !stillCounts(saved, scan, now, evaluations);
  const button = saved ? (
    <p className="check-title already-checked">
      <Icon {...outcomeLook(saved, past)} />
      <span>Already checked: {describeSaved(saved, past)}.</span>
    </p>
  ) : (
    <CheckButton
      {...target}
      label="Check against policy"
      describedBy={`${id}-help`}
    />
  );
  const error = (
    <>
      <CheckProblem {...target} />
      {late}
    </>
  );
  return inTab ? (
    <div className="policy-check">
      {policyMenu}
      {versionMenu}
      {help}
      {button}
      {error}
    </div>
  ) : (
    <div className="pick">
      {policyMenu}
      {versionMenu}
      {button}
      {error}
      {help}
    </div>
  );
}

/** As much room as the menus in the box take, while the policies load. */
export function PolicyPickerSpace() {
  return (
    <div className="pick">
      {['Policy', 'Version'].map((label) => (
        <div
          key={label}
          className={label === 'Policy' ? 'field policy-field' : 'field'}
        >
          <span>{label}</span>
          <select disabled />
        </div>
      ))}
      <button type="button" className="button-primary" disabled>
        Check against policy
      </button>
      <Rules />
    </div>
  );
}
