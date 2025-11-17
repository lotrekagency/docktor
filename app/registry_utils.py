"""Registry utilities for image update checking and URL generation.

This module provides utilities for:
  * Generating registry URLs for various container registries.
  * Checking if newer versions of images are available in registries.
"""

from __future__ import annotations

from typing import Tuple
import logging
import docker

logger = logging.getLogger("scanner.registry")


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
        
        # Get local image digest
        try:
            local_image = client.images.get(image_ref)
            local_digest = local_image.id
        except Exception as e:
            logger.warning("Could not get local image %s: %s", image_ref, e)
            return False, "", registry_url
        
        # Pull latest image info from registry without downloading
        # This uses the Docker Registry API through docker-py
        try:
            # Use docker pull --dry-run equivalent by inspecting registry
            registry_data = client.images.get_registry_data(image_ref)
            remote_digest = registry_data.id if hasattr(registry_data, 'id') else ""
            
            # Compare digests
            if remote_digest and remote_digest != local_digest:
                logger.info("Update available for %s: local=%s, remote=%s", 
                           image_ref, local_digest[:12], remote_digest[:12])
                return True, remote_digest, registry_url
            
            return False, remote_digest, registry_url
            
        except docker.errors.APIError as e:
            # Handle cases where registry is unreachable or auth required
            logger.debug("Could not check registry for %s: %s", image_ref, e)
            return False, "", registry_url
            
    except Exception as e:
        logger.debug("Error checking image update for %s: %s", image_ref, e)
        return False, "", registry_url
