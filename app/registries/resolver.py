"""Read registry image indexes before selecting an image manifest."""

import json
import re
from typing import Any

from app.registries.docker_hub import (
    RegistryRequestError,
    fetch_docker_index,
    parse_docker_tag,
)

INDEX_MEDIA_TYPES = {
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
}
MANIFEST_MEDIA_TYPES = {
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
}


def load_image_index(raw_document: str) -> dict[str, Any]:
    """Read an image index.

    A response that can't be read is a registry failure. A readable response in a
    format we don't scan raises ValueError, like an index without a usable image.
    """
    try:
        document = json.loads(raw_document)
    except ValueError, RecursionError:
        raise RegistryRequestError("invalid_response") from None
    if (
        not isinstance(document, dict)
        or type(document.get("schemaVersion")) is not int
        or not _names_a_format(document)
    ):
        raise RegistryRequestError("invalid_response")
    if document["schemaVersion"] != 2:
        raise ValueError("Unsupported image index schema")
    if document.get("mediaType") not in INDEX_MEDIA_TYPES:
        raise ValueError("Unsupported image index media type")
    manifests = document.get("manifests")
    if not isinstance(manifests, list):
        raise RegistryRequestError("invalid_response")
    for manifest in manifests:
        if not isinstance(manifest, dict):
            raise RegistryRequestError("invalid_response")
        platform = manifest.get("platform")
        if platform is not None and not isinstance(platform, dict):
            raise RegistryRequestError("invalid_response")
    return document


def _names_a_format(document: dict[str, Any]) -> bool:
    if "mediaType" in document:
        return isinstance(document["mediaType"], str)
    # The field is optional, so go by the parts an index or a single image must have.
    # Schema 1 images have neither a media type nor these parts.
    return document["schemaVersion"] == 1 or not document.keys().isdisjoint(
        {"manifests", "config"}
    )


def _validated_manifest_digest(manifest: dict[str, Any]) -> str:
    media_type = manifest.get("mediaType")
    if not isinstance(media_type, str):
        raise RegistryRequestError("invalid_response")
    if media_type not in MANIFEST_MEDIA_TYPES:
        raise ValueError("Expected an image manifest for the selected platform")
    digest = manifest.get("digest")
    if (
        not isinstance(digest, str)
        or re.fullmatch(r"sha256:[0-9a-f]{64}", digest) is None
    ):
        raise RegistryRequestError("invalid_response")
    return digest


def select_amd64_digest(document: dict[str, Any]) -> str:
    candidates = []

    for manifest in document["manifests"]:
        platform = manifest.get("platform") or {}

        if (
            platform.get("os") == "linux"
            and platform.get("architecture") == "amd64"
            and platform.get("variant") in (None, "")
        ):
            candidates.append(manifest)

    if len(candidates) != 1:
        raise ValueError("Expected exactly one linux/amd64 image")

    return _validated_manifest_digest(candidates[0])


def resolve_docker_tag(image_reference: str) -> str:
    repository, tag = parse_docker_tag(image_reference)
    raw_index = fetch_docker_index(repository, tag)
    document = load_image_index(raw_index)
    digest = select_amd64_digest(document)

    return f"docker.io/{repository}@{digest}"
