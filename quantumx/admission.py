"""Bounded event-loop-owned source admission; source addresses are not identities."""

import time
from dataclasses import dataclass

from .errors import ConfigurationError


@dataclass(frozen=True)
class AdmissionPolicy:
    max_per_source: int = 16
    max_per_identity: int = 16
    source_records: int = 1024
    global_burst: int = 32
    global_rate: int = 16
    source_burst: int = 16
    source_rate: int = 8

    def __post_init__(self):
        for value in self.__dict__.values():
            if type(value) is not int or not 1 <= value <= 65536:
                raise ConfigurationError("Invalid admission policy")


@dataclass
class Bucket:
    tokens: float
    updated: float
    active: int = 0

    def refill(self, capacity, rate, now):
        self.tokens = min(capacity, self.tokens + max(0, now - self.updated) * rate)
        self.updated = max(self.updated, now)


DEFAULT_ADMISSION = AdmissionPolicy()


class Admission:
    def __init__(self, policy: AdmissionPolicy = DEFAULT_ADMISSION, clock=time.monotonic):
        self.policy, self._clock = policy, clock
        self._global = Bucket(policy.global_burst, clock())
        self._sources: dict[str, Bucket] = {}

    def enter(self, source: str) -> bool:
        p, now = self.policy, self._clock()
        self._global.refill(p.global_burst, p.global_rate, now)
        if self._global.tokens < 1:
            return False
        self._global.tokens -= 1
        if source not in self._sources:
            if len(self._sources) >= p.source_records:
                # Only fully replenished inactive state can be removed. Never
                # reset an active rate limit to admit another hostile source.
                for name, bucket in tuple(self._sources.items()):
                    bucket.refill(p.source_burst, p.source_rate, now)
                    if not bucket.active and bucket.tokens == p.source_burst:
                        del self._sources[name]
                        break
                else:
                    return False
            self._sources[source] = Bucket(p.source_burst, now)
        bucket = self._sources[source]
        bucket.refill(p.source_burst, p.source_rate, now)
        if bucket.active >= p.max_per_source or bucket.tokens < 1:
            return False
        bucket.tokens -= 1
        bucket.active += 1
        return True

    def leave(self, source: str):
        bucket = self._sources.get(source)
        if bucket is not None:
            bucket.active = max(0, bucket.active - 1)

    @property
    def source_records(self):
        return len(self._sources)
