"""State tracking utilities for preventing redundant reports.

This module provides functions to compute a hash of scan results and
persist it between executions to detect when results have changed.
"""
from __future__ import annotations

import hashlib
import json
import logging
from pathlib import Path
from typing import List, Optional

from domain_types import ScanResult

logger = logging.getLogger("scanner")


def compute_results_hash(results: List[ScanResult]) -> str:
    """Compute a deterministic hash of scan results.
    
    The hash is based on:
    - Image names
    - Vulnerability counts by severity
    - Total findings
    - Update availability status
    - Latest digest (if available)
    
    This captures the essence of what would change in a report without
    being overly sensitive to minor variations in vulnerability details.
    
    Args:
        results: List of scan results to hash.
        
    Returns:
        SHA256 hex digest of the results.
    """
    # Sort results by image name for deterministic ordering
    sorted_results = sorted(results, key=lambda r: r.image)
    
    # Build a simplified representation focusing on key changes
    data_to_hash = []
    for result in sorted_results:
        data_to_hash.append({
            "image": result.image,
            "findings": result.findings,
            "sev_counts": dict(sorted(result.sev_counts.items())),
            "update_available": result.update_available,
            "latest_digest": result.latest_digest,
            "containers": sorted(result.containers),
        })
    
    # Convert to JSON with sorted keys for determinism
    json_str = json.dumps(data_to_hash, sort_keys=True, separators=(',', ':'))
    
    # Compute SHA256 hash
    hash_obj = hashlib.sha256(json_str.encode('utf-8'))
    return hash_obj.hexdigest()


def load_last_hash(state_file: Path) -> Optional[str]:
    """Load the hash from the last execution.
    
    Args:
        state_file: Path to the state file.
        
    Returns:
        The previous hash if available, None otherwise.
    """
    if not state_file.exists():
        logger.debug("State file does not exist: %s", state_file)
        return None
    
    try:
        with open(state_file, 'r') as f:
            state = json.load(f)
            last_hash = state.get("last_results_hash")
            if last_hash:
                logger.info("Loaded previous results hash: %s", last_hash[:16])
            return last_hash
    except (json.JSONDecodeError, IOError) as e:
        logger.warning("Failed to load state file %s: %s", state_file, e)
        return None


def save_current_hash(state_file: Path, results_hash: str) -> None:
    """Save the current results hash to the state file.
    
    Args:
        state_file: Path to the state file.
        results_hash: The hash to save.
    """
    try:
        # Ensure parent directory exists
        state_file.parent.mkdir(parents=True, exist_ok=True)
        
        state = {"last_results_hash": results_hash}
        with open(state_file, 'w') as f:
            json.dump(state, f, indent=2)
        
        logger.info("Saved current results hash: %s", results_hash[:16])
    except IOError as e:
        logger.error("Failed to save state file %s: %s", state_file, e)
