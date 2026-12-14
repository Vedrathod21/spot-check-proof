"""
Base workload adapter interface.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence

from seed_engine.prng import DeterministicPRNG
from evidence_engine.checkpoint import Checkpoint


@dataclass
class WorkloadManifest:
    task_id: str
    workload_type: str
    workload_version: str
    num_tiles: int
    work_per_tile: int  # e.g. iterations
    parameters: Dict[str, Any] = field(default_factory=dict)

    def canonical_dict(self) -> Dict[str, Any]:
        return {
            "task_id": self.task_id,
            "workload_type": self.workload_type,
            "workload_version": self.workload_version,
            "num_tiles": self.num_tiles,
            "work_per_tile": self.work_per_tile,
            "parameters": self.parameters,
        }


class WorkloadAdapter(ABC):
    """Common interface for all workload types."""

    @abstractmethod
    def validate_manifest(self, manifest: WorkloadManifest) -> None:
        """Raise ValueError if manifest is invalid."""

    @abstractmethod
    def execute(
        self,
        manifest: WorkloadManifest,
        rng: DeterministicPRNG,
    ) -> tuple[bytes, List[Checkpoint]]:
        """
        Execute full workload.
        Returns (final_output_hash, list_of_checkpoints).
        """

    @abstractmethod
    def replay_tile(
        self,
        manifest: WorkloadManifest,
        tile_index: int,
        rng: DeterministicPRNG,
    ) -> bytes:
        """Recompute a single tile independently. Returns output commitment (hash)."""

    @abstractmethod
    def compare_results(self, expected: bytes, actual: bytes) -> bool:
        """Return True if results match under workload comparison rules."""
