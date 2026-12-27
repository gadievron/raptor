"""
Fuzzing Memory - Learning and Knowledge Persistence

This module enables RAPTOR to learn from past fuzzing campaigns and
improve over time through persistent knowledge storage.
"""

import fcntl
import json
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, TYPE_CHECKING

from core.json import load_json, save_json
from core.logging import get_logger

if TYPE_CHECKING:
    from collections.abc import Iterator

logger = get_logger()


@dataclass
class FuzzingKnowledge:
    """
    A piece of learned knowledge from fuzzing.

    Knowledge can be about:
    - Which strategies work well for certain binary types
    - Which mutations led to crashes
    - Which crashes were exploitable
    - Which exploit techniques succeeded
    """

    knowledge_type: str  # strategy, crash_pattern, exploit_technique, binary_characteristic
    key: str  # Identifier for this knowledge (e.g., "asan_binary_strategy", "heap_overflow_pattern")
    value: Any  # The actual knowledge (can be dict, string, number, etc.)

    # Metadata
    confidence: float = 0.5  # 0.0 to 1.0 - how confident are we in this knowledge?
    success_count: int = 0  # How many times has this knowledge led to success?
    failure_count: int = 0  # How many times has it failed?
    last_updated: float = field(default_factory=time.time)

    # Context
    binary_hash: str | None = None  # Which binary did we learn this from?
    campaign_id: str | None = None  # Which fuzzing campaign?

    def _coerce_confidence(self) -> None:
        """Shared-file entries may carry a non-numeric confidence
        (other processes' writes / hand edits) — reset to the neutral
        default instead of raising into the caller."""
        if not isinstance(self.confidence, (int, float)):
            self.confidence = 0.5

    def update_success(self) -> None:
        """Record a successful application of this knowledge."""
        self._coerce_confidence()
        self.success_count += 1
        self.confidence = min(1.0, self.confidence + 0.1)
        self.last_updated = time.time()

    def update_failure(self) -> None:
        """Record a failed application of this knowledge."""
        self._coerce_confidence()
        self.failure_count += 1
        self.confidence = max(0.0, self.confidence - 0.05)
        self.last_updated = time.time()

    def total_applications(self) -> int:
        """Total times this knowledge has been applied."""
        return self.success_count + self.failure_count

    def success_rate(self) -> float:
        """Calculate success rate (0.0 to 1.0)."""
        total = self.total_applications()
        if total == 0:
            return 0.0
        return self.success_count / total


class FuzzingMemory:
    """
    Persistent memory system for fuzzing knowledge.

    Enables RAPTOR to:
    - Remember what worked in past campaigns
    - Learn from successes and failures
    - Improve strategies over time
    - Share knowledge between fuzzing sessions
    """

    def __init__(self, memory_file: Path | None = None) -> None:
        """
        Initialise fuzzing memory.
        Right now we use json and ideally we should be using sqlite or similar for scalability.

        Args:
            memory_file: Path to JSON file for persistent storage
        """
        if memory_file is None:
            memory_file = Path.home() / ".raptor" / "fuzzing_memory.json"
            from core.security.private_folder import ensure_private_folder
            ensure_private_folder(memory_file.parent)  # Also holds the projects registry.

        self.memory_file = Path(memory_file)
        self.memory_file.parent.mkdir(parents=True, exist_ok=True)

        # In-memory knowledge store
        self.knowledge: dict[str, FuzzingKnowledge] = {}

        # Campaign history
        self.campaigns: list[dict] = []

        # Batched save: avoid writing to disk on every remember() call
        self._dirty_count: int = 0
        self._save_batch_size: int = 50
        self._last_save_time: float = 0.0
        self._save_interval: float = 30.0  # seconds
        # Failure backoff for the remember() auto-save: after a failed
        # save the dirty state is deliberately KEPT (the retry-on-next-
        # flush contract), which leaves the batch trigger armed — every
        # subsequent remember() would re-attempt the save, and when the
        # failure is a wedged lock holder each attempt stalls the
        # caller for the full lock deadline. Gate retries to one per
        # save interval instead (0.0 = no backoff pending).
        self._next_save_earliest: float = 0.0

        # Keys deliberately removed this session (prune) — the
        # merge-on-save must not resurrect them from disk.
        self._removed_keys: set[str] = set()

        # Load existing memory
        self.load()

        # Debug: constructor detail — fires once per process and every
        # RAPTOR subprocess constructs one, so at INFO it was among the
        # top repeated lines in the audit trail.
        logger.debug("Fuzzing memory initialised: %d knowledge entries loaded", len(self.knowledge))

    def load(self) -> None:
        """Load memory from persistent storage."""
        if not self.memory_file.exists():
            logger.debug("No existing memory file at %s", self.memory_file)
            return

        try:
            data = load_json(self.memory_file)
            if not isinstance(data, dict):
                logger.warning("Failed to parse memory file: %s", self.memory_file)
                return

            # Load knowledge entries
            for key, k_dict in data.get("knowledge", {}).items():
                self.knowledge[key] = self._knowledge_from_dict(k_dict)

            # Load campaign history
            self.campaigns = data.get("campaigns", [])

            logger.debug("Loaded %d knowledge entries, %d past campaigns", len(self.knowledge), len(self.campaigns))

        except Exception as e:  # noqa: BLE001 — memory is additive; never crash the campaign
            logger.error("Failed to load memory: %s", e)

    @staticmethod
    def _coerce_count(value: Any) -> int:
        """Shared-file counters may arrive as non-ints (another
        process's schema drift, hand edits) — reset to 0 instead of
        letting ``+= 1`` / ``success_rate`` raise AFTER the campaign
        finished, destroying the run's report. Mirrors
        ``_coerce_confidence``."""
        if isinstance(value, bool) or not isinstance(value, int):
            return 0
        return max(0, value)

    @staticmethod
    def _knowledge_from_dict(k_dict: dict) -> FuzzingKnowledge:
        """Rehydrate one serialised knowledge entry.

        The store is the SHARED ``fuzzing_memory.json``, writable by
        any concurrent or prior run: every numeric field is coerced at
        the boundary (same rule class as ``_coerce_confidence``) so a
        single malformed row degrades to neutral learning state
        instead of raising out of a later update/sort — memory is
        additive; it never crashes the campaign.
        """
        confidence = k_dict.get("confidence", 0.5)
        if isinstance(confidence, bool) or not isinstance(
                confidence, (int, float)):
            confidence = 0.5
        last_updated = k_dict.get("last_updated")
        if isinstance(last_updated, bool) or not isinstance(
                last_updated, (int, float)):
            last_updated = time.time()
        return FuzzingKnowledge(
            knowledge_type=k_dict["knowledge_type"],
            key=k_dict["key"],
            value=k_dict["value"],
            confidence=confidence,
            success_count=FuzzingMemory._coerce_count(
                k_dict.get("success_count", 0)),
            failure_count=FuzzingMemory._coerce_count(
                k_dict.get("failure_count", 0)),
            last_updated=float(last_updated),
            binary_hash=k_dict.get("binary_hash"),
            campaign_id=k_dict.get("campaign_id"),
        )

    #: Lock-acquisition deadline. Trade-off, both directions: longer
    #: waits ride out big concurrent merges but let ONE wedged holder
    #: (crashed mid-save under a debugger, D-state on a dead network
    #: mount) stall every campaign's periodic flush behind it; shorter
    #: waits shed load fast but can skip knowledge saves under mere
    #: contention. Saves are additive best-effort (a timed-out save
    #: logs and retries on the next flush), so 30s errs toward
    #: liveness.
    _LOCK_TIMEOUT_S: float = 30.0

    @contextmanager
    def _locked(self) -> "Iterator[None]":
        """Exclusive advisory lock over the shared memory file.

        The store is shared across processes (default:
        ``~/.raptor/fuzzing_memory.json``) and every save is a full
        read-merge-write; without the lock two concurrent campaigns
        interleave their RMW cycles and the last writer silently
        discards the other's learned knowledge. flock on a sibling
        ``.lock`` file (never the data file itself — save_json
        replaces it by rename, which would drop the lock identity).

        Acquisition is non-blocking with a deadline: a wedged holder
        must not stall the caller forever (saves are best-effort by
        contract — ``save()`` catches and logs the timeout).
        """
        lock_path = self.memory_file.with_name(self.memory_file.name + ".lock")
        with open(lock_path, "w", encoding="utf-8") as fh:
            deadline = time.monotonic() + self._LOCK_TIMEOUT_S
            while True:
                try:
                    fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise TimeoutError(
                            f"memory lock {lock_path} not acquired "
                            f"within {self._LOCK_TIMEOUT_S:.0f}s — "
                            f"another campaign may be wedged holding it"
                        ) from None
                    time.sleep(0.05)
            try:
                yield
            finally:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)

    def _merge_from_disk(self) -> None:
        """Fold concurrent writers' state into memory before saving.

        Newest-entry-wins per knowledge key (``last_updated``), except
        keys this session deliberately removed (prune). Campaigns are
        a union: disk order first, then our unsaved records.
        """
        if not self.memory_file.exists():
            return
        data = load_json(self.memory_file)
        if not isinstance(data, dict):
            return
        knowledge = data.get("knowledge")
        if isinstance(knowledge, dict):
            for key, k_dict in knowledge.items():
                if key in self._removed_keys:
                    continue
                if not isinstance(k_dict, dict):
                    continue
                try:
                    entry = self._knowledge_from_dict(k_dict)
                except (KeyError, TypeError):
                    continue
                ours = self.knowledge.get(key)
                if ours is None or entry.last_updated > ours.last_updated:
                    self.knowledge[key] = entry
        disk_campaigns = data.get("campaigns")
        if isinstance(disk_campaigns, list):
            # Canonical-JSON keys instead of `c not in merged`: the
            # membership test was an O(n²) dict-equality scan over a
            # store that only ever grows.
            merged = list(disk_campaigns)
            seen_keys = {self._campaign_key(c) for c in merged}
            for c in self.campaigns:
                key = self._campaign_key(c)
                if key not in seen_keys:
                    merged.append(c)
                    seen_keys.add(key)
            self.campaigns = merged

    @staticmethod
    def _campaign_key(campaign: Any) -> str:
        """Hashable identity for a campaign record (JSON-plain data;
        sort_keys makes key order irrelevant, matching dict ==)."""
        try:
            return json.dumps(campaign, sort_keys=True, default=str)
        except (TypeError, ValueError):
            return repr(campaign)

    def flush(self) -> None:
        """Flush any pending dirty state to disk.

        Counters reset only when the save actually landed: a failed
        save keeps the state dirty so the next flush retries it (the
        retry-on-next-flush contract) instead of silently marking the
        unsaved entries clean and dropping them at process exit.
        """
        if self._dirty_count > 0 and self.save():
            self._mark_saved(time.time())

    def _mark_saved(self, now: float) -> None:
        """Reset the batch/backoff counters after a SUCCESSFUL save."""
        self._dirty_count = 0
        self._last_save_time = now
        self._next_save_earliest = 0.0

    def save(self) -> bool:
        """Save memory to persistent storage.

        Lock → merge-from-disk → atomic write: concurrent campaigns
        each keep the union of learned state instead of last-writer-
        wins dropping whichever process saved first.

        Returns True when the write landed; False on failure (logged,
        never raised — memory is additive best-effort), so callers can
        keep their dirty state for the next flush.
        """
        try:
            with self._locked():
                self._save_locked()
            self._removed_keys.clear()
            return True
        except Exception as e:  # noqa: BLE001 — memory is additive; never crash the campaign
            logger.error("Failed to save memory: %s", e)
            return False

    def _save_locked(self) -> None:
        """Merge + serialise + write. Caller holds the file lock."""
        self._merge_from_disk()
        data = {
            "knowledge": {
                key: {
                    "knowledge_type": k.knowledge_type,
                    "key": k.key,
                    "value": k.value,
                    "confidence": k.confidence,
                    "success_count": k.success_count,
                    "failure_count": k.failure_count,
                    "last_updated": k.last_updated,
                    "binary_hash": k.binary_hash,
                    "campaign_id": k.campaign_id,
                }
                for key, k in self.knowledge.items()
            },
            "campaigns": self.campaigns,
            "last_saved": time.time(),
        }
        save_json(self.memory_file, data)
        logger.debug("Memory saved to %s", self.memory_file)

    def remember(self, knowledge: FuzzingKnowledge) -> None:
        """
        Store a piece of knowledge.

        Args:
            knowledge: Knowledge to remember
        """
        key = f"{knowledge.knowledge_type}:{knowledge.key}"

        if key in self.knowledge:
            # Update existing knowledge
            existing = self.knowledge[key]
            existing.value = knowledge.value
            existing.last_updated = time.time()
            logger.debug("Updated knowledge: %s", key)
        else:
            # Store new knowledge
            self.knowledge[key] = knowledge
            logger.info("Learned new knowledge: %s", key)

        self._dirty_count += 1
        now = time.time()
        elapsed = now - self._last_save_time
        due = (
            self._dirty_count >= self._save_batch_size
            or elapsed >= self._save_interval
        )
        if due and now >= self._next_save_earliest:
            if self.save():
                self._mark_saved(now)
            else:
                # Keep the dirty state (retried on the next flush) but
                # back off: the batch trigger stays armed, and when the
                # failure is a wedged lock holder every immediate retry
                # would stall remember() for the full lock deadline.
                self._next_save_earliest = now + self._save_interval

    def recall(self, knowledge_type: str, key: str) -> FuzzingKnowledge | None:
        """
        Retrieve a piece of knowledge.

        Args:
            knowledge_type: Type of knowledge to recall
            key: Specific key to look up

        Returns:
            Knowledge if found, None otherwise
        """
        lookup_key = f"{knowledge_type}:{key}"
        return self.knowledge.get(lookup_key)

    def find_similar(self, knowledge_type: str,
                     min_confidence: float = 0.5) -> list[FuzzingKnowledge]:
        """
        Find all knowledge of a certain type with sufficient confidence.

        Args:
            knowledge_type: Type of knowledge to find
            min_confidence: Minimum confidence threshold

        Returns:
            List of matching knowledge entries
        """
        results = [k for k in self.knowledge.values() if k.knowledge_type == knowledge_type and k.confidence >= min_confidence]

        # Sort by confidence (highest first)
        results.sort(key=lambda x: x.confidence, reverse=True)
        return results

    def record_strategy_success(self, strategy_name: str, binary_hash: str,
                                crashes_found: int, exploitable_crashes: int) -> None:
        """
        Record that a fuzzing strategy was successful.

        The stored ``value`` dict is a snapshot of the most recent run —
        each call overwrites the previous crash counts rather than
        accumulating them. Cumulative history lives in the entry's
        success/failure counters (``update_success`` / ``update_failure``),
        unlike ``record_crash_pattern`` which accumulates counts inside
        ``value`` itself.

        Args:
            strategy_name: Name of the strategy
            binary_hash: Hash of the binary fuzzed
            crashes_found: Number of crashes found
            exploitable_crashes: Number of exploitable crashes
        """
        key = f"strategy_{strategy_name}_{binary_hash}"

        knowledge = self.recall("strategy", key)
        if knowledge is None:
            knowledge = FuzzingKnowledge(
                knowledge_type="strategy",
                key=key,
                value={
                    "name": strategy_name,
                    "crashes_found": crashes_found,
                    "exploitable_crashes": exploitable_crashes,
                },
                binary_hash=binary_hash,
            )

        # Update with success
        if crashes_found > 0:
            knowledge.update_success()
        else:
            knowledge.update_failure()

        # Update value
        knowledge.value = {
            "name": strategy_name,
            "crashes_found": crashes_found,
            "exploitable_crashes": exploitable_crashes,
        }

        self.remember(knowledge)
        logger.info("Recorded strategy result: %s - %s crashes", strategy_name, crashes_found)

    def record_crash_pattern(self, signal: str, function: str,
                            binary_hash: str, exploitable: bool) -> None:
        """
        Record a crash pattern for learning.

        Unlike ``record_strategy_success`` (latest-run snapshot), the
        stored ``value`` dict accumulates: each call increments
        ``total_count`` and, when exploitable, ``exploitable_count``.

        Args:
            signal: Crash signal (e.g., "SIGSEGV")
            function: Function where crash occurred
            binary_hash: Hash of the binary
            exploitable: Whether crash was exploitable
        """
        key = f"{signal}_{function}"

        knowledge = self.recall("crash_pattern", key)
        if knowledge is None:
            knowledge = FuzzingKnowledge(
                knowledge_type="crash_pattern",
                key=key,
                value={
                    "signal": signal,
                    "function": function,
                    "exploitable_count": 0,
                    "total_count": 0,
                },
                binary_hash=binary_hash,
            )

        # Update counts. The recalled value may be another process's
        # write to the shared file (schema drift, hand edits): a
        # non-dict value or non-int counter raised KeyError/TypeError
        # out of here into the crash-analysis path. Malformed learning
        # state resets — the store is additive best-effort.
        value = knowledge.value
        if not isinstance(value, dict):
            value = {
                "signal": signal,
                "function": function,
                "exploitable_count": 0,
                "total_count": 0,
            }
        for counter in ("total_count", "exploitable_count"):
            if not isinstance(value.get(counter), int):
                value[counter] = 0
        value["total_count"] += 1
        if exploitable:
            value["exploitable_count"] += 1
            knowledge.update_success()
        else:
            knowledge.update_failure()

        knowledge.value = value
        self.remember(knowledge)

    def record_exploit_technique(self, technique: str, crash_type: str,
                                binary_characteristics: dict, success: bool) -> None:
        """
        Record whether an exploit technique worked.

        Args:
            technique: Exploit technique used (e.g., "ROP", "heap_spray")
            crash_type: Type of crash (e.g., "heap_overflow", "stack_overflow")
            binary_characteristics: Binary features (ASLR, NX, etc.)
            success: Whether exploit succeeded
        """
        key = f"{technique}_{crash_type}"

        knowledge = self.recall("exploit_technique", key)
        if knowledge is None:
            knowledge = FuzzingKnowledge(
                knowledge_type="exploit_technique",
                key=key,
                value={
                    "technique": technique,
                    "crash_type": crash_type,
                    "binary_characteristics": binary_characteristics,
                },
            )

        if success:
            knowledge.update_success()
        else:
            knowledge.update_failure()

        self.remember(knowledge)
        logger.info("Recorded exploit technique: %s - %s", technique, 'success' if success else 'failure')

    def get_best_strategy(self, binary_hash: str) -> str | None:
        """
        Get the best fuzzing strategy for a binary based on past experience.

        Args:
            binary_hash: Hash of the binary

        Returns:
            Strategy name if found, None otherwise
        """
        # Find all strategies for this binary. The value dict is a
        # shared-file payload: a non-dict value or missing/junk name
        # (another process's schema drift, hand edits) is not a
        # usable strategy — skip it rather than raise out of a read
        # path (memory is additive; it never crashes the campaign).
        strategies = [
            k for k in self.knowledge.values()
            if k.knowledge_type == "strategy" and k.binary_hash == binary_hash
            and isinstance(k.value, dict)
            and isinstance(k.value.get("name"), str)
        ]

        if not strategies:
            return None

        # Sort by confidence and success rate
        strategies.sort(key=lambda k: (k.confidence, k.success_rate()), reverse=True)

        best = strategies[0]
        logger.info(
            "Best strategy for binary: %s (confidence: %.2f, success rate: %.2f)",
            best.value['name'], best.confidence, best.success_rate(),
        )

        return best.value["name"]

    def is_crash_likely_exploitable(self, signal: str, function: str) -> float:
        """
        Predict if a crash is likely exploitable based on past patterns.

        Args:
            signal: Crash signal
            function: Function where crash occurred

        Returns:
            Probability between 0.0 and 1.0
        """
        key = f"{signal}_{function}"
        knowledge = self.recall("crash_pattern", key)

        if knowledge is None:
            # No past data - use signal-based heuristic
            signal_probs = {
                "SIGSEGV": 0.7, 11: 0.7,
                "SIGABRT": 0.5, 6: 0.5,
                "SIGILL": 0.4, 4: 0.4,
                "SIGFPE": 0.2, 8: 0.2,
            }
            # Callers may pass signal as a string-encoded int ("11")
            # which misses the int key (11).  Normalise first.
            lookup_key: Any = signal
            try:
                lookup_key = int(signal)
            except (TypeError, ValueError):
                pass
            return signal_probs.get(lookup_key, 0.3)

        # Use historical data. Same shared-file shape hazard as
        # record_crash_pattern: malformed entries read as no-data
        # instead of raising into the crash-analysis path.
        value = knowledge.value
        if not isinstance(value, dict):
            return 0.3
        total = value.get("total_count")
        exploitable = value.get("exploitable_count")
        if (not isinstance(total, int) or not isinstance(exploitable, int)
                or total <= 0):
            return 0.3

        exploitable_rate = exploitable / total

        # Combine with confidence
        confidence = (knowledge.confidence
                      if isinstance(knowledge.confidence, (int, float))
                      else 0.5)
        return exploitable_rate * confidence

    def record_campaign(self, campaign_data: dict) -> None:
        """
        Record a complete fuzzing campaign for future reference.

        Args:
            campaign_data: Dictionary with campaign information
        """
        campaign_data["timestamp"] = time.time()
        campaign_data["date"] = datetime.now(timezone.utc).isoformat()

        self.campaigns.append(campaign_data)
        # save() serialises the entire knowledge dict too, so any pending
        # dirty entries are persisted here — reset the batch counters like
        # flush() does, or the next remember()/flush() rewrites the same
        # data redundantly. Only on success: a failed save must leave the
        # state dirty so the next flush retries it.
        if self.save():
            self._mark_saved(time.time())

        logger.info("Recorded campaign: %s", campaign_data.get('binary_name', 'unknown'))

    def get_statistics(self) -> dict:
        """Get memory statistics."""
        stats = {
            "total_knowledge": len(self.knowledge),
            "total_campaigns": len(self.campaigns),
            "knowledge_by_type": {},
            "average_confidence": 0.0,
        }

        # Count by type
        for k in self.knowledge.values():
            k_type = k.knowledge_type
            if k_type not in stats["knowledge_by_type"]:  # type: ignore[operator]
                stats["knowledge_by_type"][k_type] = 0  # type: ignore[index]
            stats["knowledge_by_type"][k_type] += 1  # type: ignore[index]

        # Average confidence
        if self.knowledge:
            stats["average_confidence"] = sum(
                k.confidence for k in self.knowledge.values()
            ) / len(self.knowledge)

        return stats

    def prune_low_confidence(self, threshold: float = 0.2) -> None:
        """
        Remove knowledge with very low confidence.

        Args:
            threshold: Minimum confidence to keep
        """
        before_count = len(self.knowledge)

        kept = {
            key: k for key, k in self.knowledge.items()
            if k.confidence >= threshold
        }
        # Tombstone the removed keys so the merge-on-save doesn't
        # immediately resurrect them from the shared file.
        self._removed_keys.update(set(self.knowledge) - set(kept))
        self.knowledge = kept

        pruned = before_count - len(self.knowledge)
        if pruned > 0:
            logger.info("Pruned %s low-confidence knowledge entries", pruned)
            # Full-state save — reset the batch counters only on
            # success (see record_campaign).
            if self.save():
                self._mark_saved(time.time())
