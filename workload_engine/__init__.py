"""Workload adapters for different computation types."""
from .base import WorkloadAdapter, WorkloadManifest
from .tile_compute import TileComputeAdapter

__all__ = ["WorkloadAdapter", "WorkloadManifest", "TileComputeAdapter"]
