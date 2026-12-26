import type { EvaluationRecord, RuleExplanation } from '../../api/types';
import { Icon } from '../../components/Icon';
import { formatNumber } from './format';

const order: { id: RuleExplanation['rule_id']; label: string }[] = [
  { id: 'max_critical', label: 'Critical' },
  { id: 'max_high', label: 'High' },
  { id: 'unknown_severity_action', label: 'Unknown severity' },
  { id: 'require_sbom', label: 'Software list' },
];
function describeLimit(maximum: number) {
  return maximum === 0 ? 'None' : `Up to ${formatNumber(maximum)}`;
}
function describeAllowed(
  id: RuleExplanation['rule_id'],
  rules: EvaluationRecord['rule_snapshot'],
) {
  switch (id) {
    case 'max_critical':
      return describeLimit(rules.max_critical);
    case 'max_high':
      return describeLimit(rules.max_high);
    case 'unknown_severity_action':
      return rules.unknown_severity_action === 'fail' ? 'None' : 'Any number';
    case 'require_sbom':
      return rules.require_sbom ? 'Required' : 'Not required';
  }
}
function describeFound(actual: RuleExplanation['actual']) {
  if (typeof actual === 'boolean') return actual ? 'Saved' : 'Missing';
  return typeof actual === 'number' ? formatNumber(actual) : actual;
}

export function RuleTable({
  evaluation,
  past,
}: {
  evaluation: EvaluationRecord;
  /** The result no longer counts, so no rule is green. */
  past: boolean;
}) {
  return (
    <>
      <table className="rule-table">
        <caption className="sr-only">Result for each rule</caption>
        <thead>
          <tr>
            <th scope="col">Rule</th>
            <th scope="col">Allowed</th>
            <th scope="col">Found</th>
            <th scope="col">Result</th>
          </tr>
        </thead>
        <tbody>
          {order.map(({ id, label }) => {
            const rule = evaluation.rules.find((item) => item.rule_id === id);
            return (
              rule && (
                <tr key={id}>
                  <th scope="row">{label}</th>
                  <td>{describeAllowed(id, evaluation.rule_snapshot)}</td>
                  <td>{describeFound(rule.actual)}</td>
                  <td>
                    <span
                      className={`rule-result ${rule.passed ? (past ? 'tone-plain' : 'tone-met') : 'tone-not-met'}`}
                    >
                      <Icon name={rule.passed ? 'check' : 'cross'} />
                      {rule.passed ? 'Met' : 'Not met'}
                    </span>
                  </td>
                </tr>
              )
            );
          })}
        </tbody>
      </table>
      <p className="foot">
        This policy doesn’t limit medium or low vulnerabilities.
      </p>
    </>
  );
}
