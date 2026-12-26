import pytest

from app.api.schemas import ScanSubmission
from app.persistence.repository import SCAN_FAILURE_MESSAGES
from app.registries.docker_hub import RegistryRequestError
from app.scanning import workflow
from app.scanning.trivy.process_runner import ProcessExecutionError

SUBMISSION = ScanSubmission(image_reference="docker.io/library/alpine:3.20")
PINNED = "docker.io/library/alpine@sha256:" + "a" * 64


@pytest.mark.parametrize(
    "code,saved_code,retryable",
    [
        ("rate_limited", "registry_rate_limited", True),
        ("unavailable", "registry_unavailable", True),
        ("not_found", "image_not_found", False),
        ("access_denied", "image_not_found", False),
        ("invalid_response", "registry_unavailable", False),
        ("output_limit", "registry_unavailable", False),
    ],
)
def test_registry_errors_keep_their_reason_and_retry_classification(
    monkeypatch, code, saved_code, retryable
):
    def fail(reference):
        raise RegistryRequestError(code)

    monkeypatch.setattr(workflow, "resolve_docker_tag", fail)
    with pytest.raises(workflow.ScanWorkflowError) as error:
        workflow.collect_trivy_result(SUBMISSION)
    assert error.value.code == saved_code
    assert error.value.retryable is retryable


def test_image_without_a_usable_version_is_not_retryable(monkeypatch):
    def invalid(reference):
        raise ValueError("private invalid input details")

    monkeypatch.setattr(workflow, "resolve_docker_tag", invalid)
    with pytest.raises(workflow.ScanWorkflowError) as error:
        workflow.collect_trivy_result(SUBMISSION)
    assert error.value.code == "image_unsupported"
    assert error.value.retryable is False
    assert "private" not in str(error.value)


@pytest.mark.parametrize(
    "code,retryable",
    [
        ("timeout", True),
        ("unavailable", False),
        ("execution_failed", False),
        ("output_limit", False),
        ("invalid_output", False),
    ],
)
def test_process_errors_keep_their_retry_classification(monkeypatch, code, retryable):
    monkeypatch.setattr(workflow, "resolve_docker_tag", lambda reference: PINNED)

    def fail(reference):
        raise ProcessExecutionError(code)

    monkeypatch.setattr(workflow, "run_trivy_scan", fail)
    with pytest.raises(workflow.ScanWorkflowError) as error:
        workflow.collect_trivy_result(SUBMISSION)
    assert error.value.retryable is retryable


def test_malformed_report_is_not_retryable(monkeypatch):
    monkeypatch.setattr(workflow, "resolve_docker_tag", lambda reference: PINNED)
    monkeypatch.setattr(
        workflow, "run_trivy_scan", lambda reference: "private invalid JSON"
    )
    with pytest.raises(workflow.ScanWorkflowError) as error:
        workflow.collect_trivy_result(SUBMISSION)
    assert error.value.code == "invalid_report"
    assert error.value.retryable is False
    assert "private" not in str(error.value)


def test_every_registry_error_and_saved_code_is_covered():
    codes = workflow._REGISTRY_FAILURE_CODES
    assert codes.keys() == RegistryRequestError._messages.keys()
    assert {*codes.values(), "image_unsupported"} <= SCAN_FAILURE_MESSAGES.keys()
    assert all(SCAN_FAILURE_MESSAGES.values())
