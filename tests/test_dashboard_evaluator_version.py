import re
from pathlib import Path

from app.policies.evaluator import EVALUATOR_VERSION

DASHBOARD_WORDING = (
    Path(__file__).parents[1] / "frontend/src/features/scans/policyWording.ts"
)


def test_dashboard_uses_the_current_evaluator_version():
    # The dashboard offers no new check for a decision made by this version.
    source = DASHBOARD_WORDING.read_text(encoding="utf-8")
    versions = re.findall(
        r"^(?:export )?const CURRENT_EVALUATOR = (\d+);$", source, re.MULTILINE
    )
    assert len(versions) == 1, (
        f"Expected one 'const CURRENT_EVALUATOR = <number>;' in {DASHBOARD_WORDING}"
    )
    assert int(versions[0]) == EVALUATOR_VERSION, (
        f"The dashboard has CURRENT_EVALUATOR = {versions[0]}, but "
        f"app/policies/evaluator.py has EVALUATOR_VERSION = {EVALUATOR_VERSION}. "
        "Change them together."
    )
