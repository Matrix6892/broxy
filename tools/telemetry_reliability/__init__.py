"""Deterministic lock-reliability and linearizability harness for Broxy telemetry.

Stdlib-only verification suite under `tools/telemetry_reliability/`.
All outputs are closed aggregate counts and booleans with zero raw diagnostics.
"""

from __future__ import annotations

from .model import (
    COMPARE_SCHEMA_VERSION,
    EFFICIENCY_LOCK_TIMEOUT_STDERR,
    LEGACY_EFFICIENCY_STDERR,
    LEGACY_STEP_STDERR,
    SCHEMA_VERSION,
    STEP_CODES,
    STEP_CONFIRMED_STDOUT,
    STEP_LOCK_TIMEOUT_STDERR,
    LockMode,
    ReadOutcomeClass,
    StepOutcomeClass,
    compare_reports,
)

__all__ = [
    "COMPARE_SCHEMA_VERSION",
    "EFFICIENCY_LOCK_TIMEOUT_STDERR",
    "LEGACY_EFFICIENCY_STDERR",
    "LEGACY_STEP_STDERR",
    "SCHEMA_VERSION",
    "STEP_CODES",
    "STEP_CONFIRMED_STDOUT",
    "STEP_LOCK_TIMEOUT_STDERR",
    "LockMode",
    "ReadOutcomeClass",
    "StepOutcomeClass",
    "compare_reports",
]
