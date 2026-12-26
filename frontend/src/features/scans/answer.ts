import type { EvaluationRecord, ScanDetails } from '../../api/types';
import type { IconName } from '../../components/Icon';
import { formatDuration, joinWords, systemName } from './format';
import {
  allowedVulnerabilities,
  countAllowed,
  describeAllowed,
  describeFailure,
  describeScanAge,
  hasNoAnswer,
  hasNewerVersion,
  hasNothingToCheck,
  isOldScan,
  isOlderRulesPass,
  isUnverifiable,
  policyLabel,
  scanAgeInDays,
  stillCounts,
} from './policyWording';
import { imageRepository, scanFormPath, shortImageName } from './reference';

const STUCK_AFTER_MS = 30 * 60_000;

type AnswerAction =
  | { label: string; to: string }
  | { label: string; retry: true }
  /** Check the scan against this policy version. */
  | { label: string; versionId: string };
/** `strong` stands out after the text, which can be empty. */
type Reason = string | { text: string; strong: string };
/** One box: the result, why, and what to do next. */
export interface Answer {
  tone:
    | 'not-met'
    | 'met'
    | 'plain'
    | 'problem'
    | 'running'
    | 'loading'
    | 'loading-policies';
  icon: IconName | 'pulse';
  heading: string;
  reasons: Reason[];
  /** Stands out in every box, whatever the result. */
  warning?: string;
  next?: string;
  action?: AnswerAction;
  /** Offer the policy menu in the box. */
  pickPolicy?: boolean;
  /** Read out when the page changes to this answer; the heading if absent. */
  announcement?: string;
}

const scanAgain = (scan: ScanDetails): AnswerAction => ({
  label: 'Scan again',
  to: scanFormPath(scan.image_reference),
});
/** The tag is left to type. */
const otherTag = (scan: ScanDetails, label: string): AnswerAction => ({
  label,
  to: scanFormPath(`${imageRepository(scan.image_reference)}:`),
});

export const scanNotFound: Answer = {
  tone: 'problem',
  icon: 'warning',
  heading: 'Scan not found',
  reasons: [
    'There is no saved scan at this address. The link may be incomplete, or the scan history was cleared.',
  ],
  next: 'go back to your scans.',
  action: { label: 'Back to scans', to: '/scans' },
};
export const scanNotLoaded: Answer = {
  tone: 'problem',
  icon: 'warning',
  heading: 'Couldn’t load this scan',
  reasons: ['ContainerGuard didn’t answer. The saved scan isn’t affected.'],
  next: 'check that ContainerGuard is running, then try again.',
  action: { label: 'Try again', retry: true },
};

const triesUpTo = 'ContainerGuard tries up to 3 times before the scan fails.';
function retryReason(code: string) {
  switch (code) {
    case 'registry_unavailable':
      return `Docker Hub didn’t answer in time. ${triesUpTo}`;
    case 'registry_rate_limited':
      return `Docker Hub is limiting requests. ${triesUpTo}`;
    case 'scanner_timeout':
      return `The scan took too long. ${triesUpTo}`;
    default:
      return triesUpTo;
  }
}

/** A scan that hasn't finished. Without contact, it may no longer be current. */
export function progressAnswer(
  scan: ScanDetails,
  now: number,
  lostContact: boolean,
): Answer {
  if (scan.status === 'queued') {
    const waiting = now - Date.parse(scan.created_at);
    if (!lostContact && waiting >= STUCK_AFTER_MS)
      return {
        tone: 'problem',
        icon: 'warning',
        heading: `Still waiting after ${formatDuration(waiting)}`,
        reasons: [
          'Other scans may be ahead of it, or the part of ContainerGuard that runs scans may have stopped.',
        ],
        next: 'look at your scans. If none is running, follow “Recover an interrupted scan” in the README.',
        action: { label: 'Back to scans', to: '/scans' },
        announcement: 'Still waiting. Look at your scans.',
      };
    if (scan.failure_code !== null)
      return {
        tone: 'plain',
        icon: 'clock',
        heading: lostContact ? 'Trying again' : 'Trying again in a few seconds',
        reasons: [retryReason(scan.failure_code)],
      };
    return {
      tone: 'plain',
      icon: 'clock',
      heading: 'Waiting to start',
      reasons: [
        lostContact
          ? 'The scan may have started. This page will update when it reconnects.'
          : 'The scan starts as soon as the scanner is free. This page updates by itself, and you can leave it.',
      ],
    };
  }
  if (lostContact)
    return {
      tone: 'running',
      icon: 'pulse',
      heading: 'Scanning',
      reasons: [
        'The scan may still be running. This page will update when it reconnects.',
      ],
    };
  const elapsed = now - Date.parse(scan.started_at ?? scan.created_at);
  if (elapsed >= STUCK_AFTER_MS)
    return {
      tone: 'problem',
      icon: 'warning',
      heading: `Still scanning after ${formatDuration(elapsed)}`,
      reasons: [
        'A scan normally ends within 30 minutes, even with retries. It was probably interrupted, and it won’t restart by itself.',
      ],
      next: 'follow “Recover an interrupted scan” in the README.',
      announcement: 'Still scanning. It was probably interrupted.',
    };
  return {
    tone: 'running',
    icon: 'pulse',
    heading: `Scanning, ${formatDuration(elapsed)} so far`,
    reasons: [
      'There is no result yet. This page updates by itself, and you can leave it.',
    ],
    // The time changes every second, so it isn't read out.
    announcement: 'Scanning',
  };
}

export function failureAnswer(scan: ScanDetails): Answer {
  const failed = (
    problem: string | null,
    reason: string,
    next: string,
    action = scanAgain(scan),
  ): Answer => ({
    tone: 'problem',
    icon: 'warning',
    heading: problem ? `Scan failed: ${problem}` : 'Scan failed',
    reasons: [reason],
    next,
    action,
  });
  switch (scan.failure_code) {
    case 'image_not_found':
      return failed(
        'image not found',
        'Docker Hub has no public image with this name and tag. It may be misspelled, private or removed.',
        'check the name and tag on Docker Hub, then correct it here.',
        { label: 'Correct the name', to: scanFormPath(scan.image_reference) },
      );
    case 'registry_rate_limited':
      return failed(
        'Docker Hub is limiting requests',
        'Docker Hub only allows so many requests at a time without an account. The name you typed isn’t the problem.',
        'wait a while, then scan again.',
      );
    case 'registry_unavailable':
      return failed(
        'couldn’t reach Docker Hub',
        'ContainerGuard got no usable answer from Docker Hub, so the image wasn’t scanned.',
        'check your internet connection, then scan again.',
      );
    case 'image_unsupported':
      return failed(
        'no version ContainerGuard can read',
        'Docker Hub has this image, but not in a form ContainerGuard can scan. It needs a tag with one linux/amd64 version.',
        'try another tag of the same image.',
        otherTag(scan, 'Change the tag'),
      );
    case 'resolution_failed':
      return failed(
        'couldn’t get the image',
        'Docker Hub didn’t have it, didn’t answer, or has no version ContainerGuard can read. Older scans didn’t save which.',
        'scan again to see the exact reason.',
      );
    case 'enqueue_failed':
      return failed(
        'it couldn’t be queued',
        'The scan never started. The name you typed isn’t the problem.',
        'check that Redis is running, then scan again.',
      );
    case 'scanner_timeout':
      return failed(
        'it took too long',
        'The scan was stopped at its time limit. There is no result, so this doesn’t tell you whether the image is safe.',
        'scan again. Very large images may keep reaching the limit.',
      );
    case 'scanner_unavailable':
      return failed(
        'the scanner didn’t start',
        'The image wasn’t scanned. The name you typed isn’t the problem.',
        'check that the scanner is installed in the worker, then scan again.',
      );
    case 'output_limit':
      return failed(
        'the result was too big',
        'The scanner’s result went over ContainerGuard’s size limit, so nothing was saved. This doesn’t tell you whether the image is safe.',
        'try a smaller version of the image. Scanning the same one again is unlikely to help.',
        otherTag(scan, 'Change the tag'),
      );
    case 'scanner_failed':
    case 'invalid_report':
      return failed(
        'the scanner had a problem',
        'The scanner stopped or gave a result ContainerGuard couldn’t read. There is no result, so this doesn’t tell you whether the image is safe.',
        'scan again. If it keeps failing, check the worker’s logs.',
      );
    case 'persistence_failed':
      return failed(
        'the result couldn’t be saved',
        'The image was scanned, but there is no saved result, so this doesn’t tell you whether the image is safe.',
        'scan again. If it keeps failing, check that the ContainerGuard database is running.',
      );
    default:
      return failed(
        null,
        'The exact reason isn’t available. There is no result, so this doesn’t tell you whether the image is safe.',
        'scan again.',
      );
  }
}

const nothingToCheck: Answer = {
  tone: 'plain',
  icon: 'minus',
  heading: 'Nothing to check',
  reasons: [
    'The scanner recognised no packages in this image, so it had nothing to look up. This isn’t a pass or a fail, and it doesn’t mean the image is safe.',
  ],
  next: 'look at its Dockerfile or Docker Hub page to see what it contains.',
};
/** Scans no policy check can answer for, whatever was saved. Null for the rest. */
export function uncheckableAnswer(scan: ScanDetails): Answer | null {
  if (scan.mock)
    return {
      tone: 'plain',
      icon: 'minus',
      heading: 'This is a sample, not a real scan',
      reasons: [
        'The vulnerabilities below are made up. Early versions of ContainerGuard saved them for demonstration.',
      ],
      next: 'scan a real image.',
      action: { label: 'Scan an image', to: '/scans' },
    };
  if (hasNothingToCheck(scan))
    return { ...nothingToCheck, warning: unsupportedWarning(scan) };
  if (isUnverifiable(scan))
    return {
      tone: 'plain',
      icon: 'minus',
      heading: 'Not enough saved to give an answer',
      reasons: [
        'This scan found no vulnerabilities, but it didn’t save whether the scanner recognised any packages. The image may never have been checked.',
      ],
      next: 'scan it again to find out.',
      action: scanAgain(scan),
    };
  return null;
}

function unsupportedWarning(scan: ScanDetails) {
  if (!scan.operating_system?.support_ended) return undefined;
  const name = systemName(scan.operating_system);
  return `Its operating system${name ? `, ${name},` : ''} no longer gets security updates, so there may be more than the scan found.`;
}
export function loadingChecksAnswer(
  scan: ScanDetails,
  /** The policy menu comes next, so the box is already as high as with it. */
  policies = false,
): Answer {
  return {
    tone: policies ? 'loading-policies' : 'loading',
    icon: 'pulse',
    heading: 'Loading the policy result',
    reasons: scan.vulnerabilities?.total
      ? ['The vulnerabilities are already listed below.']
      : [],
    warning: unsupportedWarning(scan),
    // The result is read out as soon as it is here.
    announcement: '',
  };
}
export function checksNotLoadedAnswer(scan: ScanDetails): Answer {
  return {
    tone: 'problem',
    icon: 'warning',
    heading: 'Couldn’t load the policy result',
    reasons: [
      'The vulnerabilities below are still correct, but there may be a policy result this page can’t show.',
    ],
    warning: unsupportedWarning(scan),
    next: 'try again.',
    action: { label: 'Try again', retry: true },
  };
}

const listPolicies = (evaluations: EvaluationRecord[]) =>
  joinWords(evaluations.map(policyLabel));

/** The other checks, when the scan data they all use couldn't be verified. */
function unreliableResults(others: EvaluationRecord[]) {
  const passed = others.filter((item) => item.outcome === 'passed');
  const failed = others.filter((item) => item.outcome === 'failed');
  const said: string[] = [];
  if (passed.length > 0) said.push(`meets ${listPolicies(passed)}`);
  if (failed.length > 0) said.push(`doesn’t meet ${listPolicies(failed)}`);
  if (said.length === 0) return [];
  const results = `said it ${said.join(', and ')}.`;
  return passed.length + failed.length === 1
    ? [
        `Another check ${results} It used the same saved data, so don’t rely on that either.`,
      ]
    : [
        `Other checks ${results} They used the same saved data, so don’t rely on them either.`,
      ];
}

/** Policies besides the leading one that are met, or whose older version was. */
function otherPasses(
  passed: EvaluationRecord[],
  leaderPassed: boolean,
  old: boolean,
): Reason[] {
  // Policies can allow different things, so only equal sentences are joined.
  const groups = new Map<string, EvaluationRecord[]>();
  for (const item of passed) {
    // A pass that leads already lists everything that is allowed.
    const allowed = leaderPassed ? undefined : countAllowed(item);
    const key = `${hasNewerVersion(item) ? 'changed' : 'newest'} ${allowed ?? ''}`;
    groups.set(key, [...(groups.get(key) ?? []), item]);
  }
  const sentences = [...groups.values()].map((group) => {
    const [first] = group;
    const single = group.length === 1;
    const changed = hasNewerVersion(first);
    const past = changed || old;
    const verb = leaderPassed
      ? `also ${past ? 'met' : 'meets'}`
      : `${past ? 'did' : 'does'} meet`;
    const change = `, but ${single ? 'that policy has' : 'those policies have'} changed since then`;
    const text = `It ${verb} ${listPolicies(group)}${changed ? change : ''}.`;
    const allowed = leaderPassed ? undefined : countAllowed(first);
    const start = changed
      ? `${single ? `Version ${first.version_number}` : 'Those versions'} allowed`
      : single
        ? 'That still allows'
        : 'Those still allow';
    return {
      changed,
      reason: allowed ? { text, strong: `${start} ${allowed}.` } : text,
    };
  });
  return [
    ...sentences.filter(({ changed }) => !changed),
    ...sentences.filter(({ changed }) => changed),
  ].map(({ reason }) => reason);
}

/** The other policies' results. The box leads with only one. */
function otherResults(
  leader: EvaluationRecord,
  others: EvaluationRecord[],
  scan: ScanDetails,
  now: number,
): Reason[] {
  if (hasNoAnswer([leader, ...others])) {
    const unanswered = others.filter((item) => item.outcome === 'error');
    return [
      ...(unanswered.length > 0
        ? [
            `There is no answer for ${listPolicies(unanswered)}.${
              leader.outcome === 'failed'
                ? ' This result used the same saved data, so don’t rely on it either.'
                : ''
            }`,
          ]
        : []),
      ...unreliableResults(others),
    ];
  }
  const failed = others.filter((item) => item.outcome === 'failed');
  const failedNow = failed.filter((item) => !hasNewerVersion(item));
  const failedBefore = failed.filter(hasNewerVersion);
  const lines: Reason[] = [];
  if (failedNow.length > 0)
    lines.push(`It doesn’t meet ${listPolicies(failedNow)} either.`);
  if (failedBefore.length > 0)
    lines.push(
      `It didn’t meet ${listPolicies(failedBefore)} either, and ${failedBefore.length === 1 ? 'that policy has' : 'those policies have'} changed since then.`,
    );
  return [
    ...lines,
    ...otherPasses(
      others.filter((item) => item.outcome === 'passed'),
      leader.outcome === 'passed',
      isOldScan(scan, now),
    ),
  ];
}

/** What to know besides the result. Each one applies whatever the result is. */
function collectWarnings(
  scan: ScanDetails,
  leader: EvaluationRecord | undefined,
  now: number,
  evaluations: EvaluationRecord[],
) {
  return {
    noAnswer: hasNoAnswer(evaluations),
    allowed: leader && describeAllowed(leader),
    policyChanged: leader !== undefined && hasNewerVersion(leader),
    old: isOldScan(scan, now)
      ? `This scan is ${scanAgeInDays(scan, now)} days old, so it doesn’t include vulnerabilities published since then.`
      : undefined,
    supportNotRecorded:
      scan.operating_system === null
        ? 'It doesn’t say whether the operating system still gets security updates, because older scans didn’t record that.'
        : undefined,
    unsupported: unsupportedWarning(scan),
  };
}
type Warnings = ReturnType<typeof collectWarnings>;

type Title = Pick<Answer, 'tone' | 'icon' | 'heading'>;
function resultTitle(
  leader: EvaluationRecord,
  outcome: 'passed' | 'failed' | 'error',
  scan: ScanDetails,
  now: number,
  evaluations: EvaluationRecord[],
): Title {
  const policyChanged = hasNewerVersion(leader);
  const name = `“${leader.policy_name}”`;
  switch (outcome) {
    case 'failed':
      return {
        tone: 'not-met',
        icon: 'cross',
        heading: `${policyChanged ? 'Didn’t' : 'Doesn’t'} meet ${policyLabel(leader)}`,
      };
    case 'error':
      return {
        tone: 'problem',
        icon: 'warning',
        heading: `No answer for ${name}`,
      };
    case 'passed':
      if (stillCounts(leader, scan, now, evaluations))
        return { tone: 'met', icon: 'check', heading: `Meets ${name}` };
      if (policyChanged)
        return {
          tone: 'plain',
          icon: 'pending',
          heading: `Not checked against the newest ${name}`,
        };
      return {
        tone: 'plain',
        icon: 'pending',
        heading: `Met ${name}, ${describeScanAge(scan, now)}`,
      };
  }
}

/** The result in sentences, with what the policy allows and whether it changed. */
function resultReasons(
  leader: EvaluationRecord,
  outcome: 'passed' | 'failed' | 'error',
  { allowed, policyChanged, old }: Warnings,
): Reason[] {
  const withAllowed = (text: string): Reason =>
    allowed ? { text, strong: allowed } : text;
  if (outcome === 'passed') {
    if (policyChanged)
      return [
        withAllowed(
          `It met version ${leader.version_number}, but this policy has changed since then.`,
        ),
      ];
    // The title of an old scan already says that it met the policy.
    return old && !allowed
      ? []
      : [withAllowed('It’s within every limit in this policy.')];
  }
  const reasons: Reason[] =
    outcome === 'failed'
      ? describeFailure(leader).reasons
      : [
          'The saved scan data couldn’t be verified, so this is neither a pass nor a fail.',
        ];
  if (allowed) reasons.push({ text: '', strong: allowed });
  if (policyChanged)
    reasons.push(
      `This policy has changed since then, and version ${leader.latest_version_number} hasn’t been checked.`,
    );
  return reasons;
}

type NextStep = Pick<Answer, 'next' | 'action' | 'pickPolicy'>;
/** One next step: the first that applies. */
function nextStep(
  scan: ScanDetails,
  leader: EvaluationRecord | undefined,
  warnings: Warnings,
  hasPolicies: boolean,
): NextStep {
  const image = shortImageName(imageRepository(scan.image_reference));
  const newerImage = otherTag(scan, 'Scan a newer version');
  // Every check used the same saved data, so a failure can't be relied on either.
  if (warnings.noAnswer)
    return { next: 'scan it again.', action: scanAgain(scan) };
  if (leader?.outcome === 'failed' && describeFailure(leader).onlyMissingList)
    return {
      next: 'scan it again to try to make the list.',
      action: scanAgain(scan),
    };
  if (warnings.old && warnings.unsupported)
    return {
      next: `move to a newer version of ${image}, because scanning this one again won’t bring back its updates.`,
      action: newerImage,
    };
  // The API can't check a scan that doesn't say which image it looked at.
  if (warnings.old || scan.digest === null || scan.platform === null)
    return {
      next: 'scan it again to get a current answer.',
      action: scanAgain(scan),
    };
  if (!leader)
    return hasPolicies
      ? {
          next: 'check it against a policy to get a clear yes or no.',
          pickPolicy: true,
        }
      : {
          next: 'create a policy, then check this scan against it.',
          action: { label: 'Create a policy', to: '/policies' },
        };
  if (warnings.policyChanged) {
    const version = `version ${leader.latest_version_number}`;
    return {
      next: `check it against ${version}${leader.outcome === 'passed' ? ' to get a clear yes or no' : ''}.`,
      action: {
        label: `Check ${version}`,
        versionId: leader.latest_policy_version_id,
      },
    };
  }
  if (leader.outcome === 'failed')
    return {
      next: `move to a newer version of ${image} that meets your policy.`,
      action: newerImage,
    };
  if (warnings.unsupported)
    return {
      next: `plan a move to a newer version of ${image}, even though this one passes.`,
      action: newerImage,
    };
  const allowed = allowedVulnerabilities(leader);
  if (allowed.length > 0) {
    const severities = joinWords(allowed.map(({ severity }) => severity));
    const single = allowed.length === 1 && allowed[0].count === 1;
    return {
      next: `look through the ${severities} ${single ? 'one' : 'ones'} below, and decide whether you accept ${single ? 'it' : 'them'}.`,
    };
  }
  return {
    next: 'nothing right now. Scan it again from time to time, because new vulnerabilities are published every day.',
  };
}

/** `evaluations` come from the API with the ones that count now first. */
export function resultAnswer(
  scan: ScanDetails,
  evaluations: EvaluationRecord[],
  hasPolicies: boolean,
  now: number,
): Answer {
  const uncheckable = uncheckableAnswer(scan);
  if (uncheckable) return uncheckable;

  const counting = evaluations.filter(
    (item) => item.current && !isOlderRulesPass(item, scan),
  );
  // Whatever the order, a pass never hides another result.
  const leader =
    counting.find((item) => item.outcome !== 'passed') ?? counting.at(0);
  const others = counting.filter((item) => item !== leader);
  const warnings = collectWarnings(scan, leader, now, counting);
  if (leader?.outcome === 'nothing_to_check')
    return { ...nothingToCheck, warning: warnings.unsupported };

  const title: Title = leader
    ? resultTitle(leader, leader.outcome, scan, now, evaluations)
    : {
        tone: 'plain',
        icon: 'pending',
        heading: 'Not checked against a policy yet',
      };
  const reasons: Reason[] = leader
    ? [
        ...resultReasons(leader, leader.outcome, warnings),
        ...otherResults(leader, others, scan, now),
      ]
    : [
        scan.vulnerabilities?.total
          ? `Whether these vulnerabilities are acceptable depends on your limits${hasPolicies ? '' : ', and you haven’t set any'}.`
          : 'The scan found no known vulnerabilities, but it hasn’t been checked against your limits.',
      ];
  for (const line of [warnings.old, warnings.supportNotRecorded])
    if (line) reasons.push(line);
  return {
    ...title,
    reasons,
    warning: warnings.unsupported,
    ...nextStep(scan, leader, warnings, hasPolicies),
  };
}
