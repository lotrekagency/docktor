"""Registry utilities for image update checking and URL generation.

This module provides utilities for:
  * Generating registry URLs for various container registries.
  * Checking if newer versions of images are available in registries.
"""

from __future__ import annotations

from typing import Dict, Optional, Tuple, TypedDict
import json
import logging
import time
from pathlib import Path

import docker

from settings import settings

logger = logging.getLogger("scanner.registry")

class CacheEntry(TypedDict, total=False):
    digest: str
    timestamp: float


_CACHE: Dict[str, CacheEntry] = {}
_CACHE_INITIALIZED = False
_CACHE_PATH: Path = settings.registry_cache_file
_CACHE_TTL = settings.registry_cache_ttl_seconds
_RATE_LIMIT_UNTIL = 0.0
_AUTH_PERFORMED = False


def _ensure_cache_loaded() -> None:
    global _CACHE_INITIALIZED
    if _CACHE_INITIALIZED:
        return
    try:
        if _CACHE_PATH.exists():
            with open(_CACHE_PATH, "r") as cache_file:
                payload = json.load(cache_file)
            entries = payload.get("entries", {}) if isinstance(payload, dict) else {}
            now = time.time()
            for image_ref, entry in entries.items():
                digest = entry.get("digest")
                timestamp = float(entry.get("timestamp", 0))
                if not digest:
                    continue
                if now - timestamp <= _CACHE_TTL:
                    _CACHE[image_ref] = {"digest": digest, "timestamp": timestamp}
    except (OSError, json.JSONDecodeError) as exc:
        logger.debug("Failed to load registry cache %s: %s", _CACHE_PATH, exc)
    finally:
        _CACHE_INITIALIZED = True


def _cache_get(image_ref: str) -> str:
    _ensure_cache_loaded()
    entry = _CACHE.get(image_ref)
    if not entry:
        return ""
    if time.time() - entry.get("timestamp", 0.0) > _CACHE_TTL:
        return ""
    return entry.get("digest", "")


def _persist_cache() -> None:
    try:
        now = time.time()
        valid_entries = {}
        for image_ref, entry in _CACHE.items():
            if now - entry.get("timestamp", 0.0) <= _CACHE_TTL and entry.get("digest"):
                valid_entries[image_ref] = entry
        _CACHE_PATH.parent.mkdir(parents=True, exist_ok=True)
        with open(_CACHE_PATH, "w") as cache_file:
            json.dump({"entries": valid_entries}, cache_file, indent=2)
    except OSError as exc:
        logger.debug("Failed to persist registry cache %s: %s", _CACHE_PATH, exc)


def _cache_set(image_ref: str, digest: str) -> None:
    if not digest:
        return
    _ensure_cache_loaded()
    _CACHE[image_ref] = {"digest": digest, "timestamp": time.time()}
    _persist_cache()


def _rate_limited() -> bool:
    return _RATE_LIMIT_UNTIL > 0 and time.time() < _RATE_LIMIT_UNTIL


def _schedule_rate_limit_backoff() -> None:
    global _RATE_LIMIT_UNTIL
    _RATE_LIMIT_UNTIL = time.time() + settings.registry_rate_limit_backoff_seconds


def _ensure_registry_login(client: docker.DockerClient) -> None:
    global _AUTH_PERFORMED
    if _AUTH_PERFORMED:
        return
    if not settings.registry_auth_username or not settings.registry_auth_password:
        return
    try:
        client.login(
            username=settings.registry_auth_username,
            password=settings.registry_auth_password,
            registry=settings.registry_auth_server,
        )
        _AUTH_PERFORMED = True
        logger.debug("Authenticated Docker client for registry checks.")
    except docker.errors.APIError as exc:
        logger.warning("Registry authentication failed: %s", exc)


def _extract_status_code(error: docker.errors.APIError) -> Optional[int]:
    response = getattr(error, "response", None)
    return getattr(response, "status_code", None) if response else None


def generate_registry_url(image_ref: str) -> str:
    """Generate a registry URL for the given image reference.
    
    Args:
        image_ref: Image reference (e.g., 'nginx:latest', 'myregistry.io/myimage:v1')
    
    Returns:
        URL to the image page in the registry (Docker Hub, GitHub, etc.)
    """
    try:
        # Remove digest if present (sha256:...)
        if "@sha256:" in image_ref:
            image_ref = image_ref.split("@sha256:")[0]
        
        # Parse the image reference and extract tag
        parts = image_ref.split("/")
        tag = "latest"  # default tag
        
        # Docker Hub official images (no slash)
        if len(parts) == 1:
            # Format: image:tag or image
            if ":" in parts[0]:
                image_name, tag = parts[0].split(":", 1)
            else:
                image_name = parts[0]
            return f"https://hub.docker.com/_/{image_name}/tags?name={tag}"
        
        # Check for registry domain
        first_part = parts[0]
        
        # Docker Hub user images (one slash, no domain)
        if len(parts) == 2 and "." not in first_part and ":" not in first_part:
            # Format: user/image:tag
            namespace = parts[0]
            if ":" in parts[1]:
                image_name, tag = parts[1].split(":", 1)
            else:
                image_name = parts[1]
            return f"https://hub.docker.com/r/{namespace}/{image_name}/tags?name={tag}"
        
        # GitHub Container Registry
        if first_part == "ghcr.io":
            # Format: ghcr.io/owner/image:tag
            owner = parts[1] if len(parts) > 1 else ""
            if len(parts) > 2:
                if ":" in parts[2]:
                    image_name, tag = parts[2].split(":", 1)
                else:
                    image_name = parts[2]
            else:
                if ":" in parts[1]:
                    image_name, tag = parts[1].split(":", 1)
                else:
                    image_name = parts[1]
            return f"https://github.com/{owner}/{image_name}/pkgs/container/{image_name}"
        
        # Google Container Registry
        if first_part in ["gcr.io", "us.gcr.io", "eu.gcr.io", "asia.gcr.io"]:
            image_path = "/".join(parts[1:])
            if ":" in image_path:
                image_path = image_path.split(":")[0]
            return f"https://console.cloud.google.com/gcr/images/{image_path}"
        
        # Amazon ECR
        if "ecr" in first_part and "amazonaws.com" in first_part:
            # Extract region and image
            region = first_part.split(".")[3] if len(first_part.split(".")) > 3 else "us-east-1"
            image_path = "/".join(parts[1:])
            if ":" in image_path:
                image_path = image_path.split(":")[0]
            return f"https://{region}.console.aws.amazon.com/ecr/repositories/{image_path}"
        
        # Azure Container Registry
        if "azurecr.io" in first_part:
            registry_name = first_part.split(".")[0]
            image_path = "/".join(parts[1:])
            if ":" in image_path:
                image_path = image_path.split(":")[0]
            return f"https://portal.azure.com/#blade/Microsoft_Azure_ContainerRegistries/RepositoryBlade/id/%2Fsubscriptions%2F{registry_name}%2FresourceGroups%2F{image_path}"
        
        # Quay.io
        if first_part == "quay.io":
            namespace = parts[1] if len(parts) > 1 else ""
            if len(parts) > 2:
                if ":" in parts[2]:
                    image_name, tag = parts[2].split(":", 1)
                else:
                    image_name = parts[2]
            else:
                if ":" in parts[1]:
                    image_name, tag = parts[1].split(":", 1)
                else:
                    image_name = parts[1]
            return f"https://quay.io/repository/{namespace}/{image_name}?tab=tags"
        
        # Generic registry - return a basic URL
        image_path = "/".join(parts[1:]) if len(parts) > 1 else parts[0]
        if ":" in image_path:
            image_path = image_path.split(":")[0]
        return f"https://{first_part}/{image_path}"
        
    except Exception as e:
        logger.debug("Could not generate registry URL for %s: %s", image_ref, e)
        return ""


def check_image_update(image_ref: str) -> Tuple[bool, str, str]:
    """Check if a newer version of the image is available in the registry.
    
    Returns:
        Tuple of (update_available, latest_digest, registry_url)
        - update_available: True if remote digest differs from local
        - latest_digest: The digest of the latest remote image
        - registry_url: URL to the image in the registry
    """
    registry_url = generate_registry_url(image_ref)
    
    try:
        client = docker.from_env()
    except Exception as exc:
        logger.debug("Could not initialize Docker client for %s: %s", image_ref, exc)
        return False, "", registry_url

    try:
        local_image = client.images.get(image_ref)
        local_digest = local_image.id
    except Exception as exc:
        logger.warning("Could not get local image %s: %s", image_ref, exc)
        return False, "", registry_url

    cached_digest = _cache_get(image_ref)
    if cached_digest:
        if cached_digest != local_digest:
            logger.debug(
                "Using cached registry digest for %s indicating an update is available.",
                image_ref,
            )
            return True, cached_digest, registry_url
        return False, cached_digest, registry_url

    if _rate_limited():
        logger.info(
            "Skipping registry lookup for %s because a rate-limit backoff is active until %s.",
            image_ref,
            time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(_RATE_LIMIT_UNTIL)),
        )
        return False, "", registry_url

    try:
        _ensure_registry_login(client)
        registry_data = client.images.get_registry_data(image_ref)
        remote_digest = registry_data.id if hasattr(registry_data, "id") else ""
        if remote_digest:
            _cache_set(image_ref, remote_digest)

        if remote_digest and remote_digest != local_digest:
            logger.info(
                "Update available for %s: local=%s, remote=%s",
                image_ref,
                local_digest[:12],
                remote_digest[:12],
            )
            return True, remote_digest, registry_url

        return False, remote_digest, registry_url

    except docker.errors.APIError as exc:
        status_code = _extract_status_code(exc)
        if status_code == 429:
            _schedule_rate_limit_backoff()
            logger.warning(
                "Docker registry rate limit reached for %s; backing off %s seconds.",
                image_ref,
                settings.registry_rate_limit_backoff_seconds,
            )
        else:
            logger.debug("Could not check registry for %s: %s", image_ref, exc)
        return False, "", registry_url
    except Exception as exc:
        logger.debug("Error checking image update for %s: %s", image_ref, exc)
        return False, "", registry_url
