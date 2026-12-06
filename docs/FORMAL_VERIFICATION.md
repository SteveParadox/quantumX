# Bounded protocol model checking

quantumX remains experimental. The checked TLA+ models are finite abstractions of
application security state. They are **not** a proof of Python/OpenSSL correctness,
TLS security, post-quantum hardness, constant-time execution, filesystem durability,
or the complete protocol for arbitrary sessions/messages. No refinement proof,
symbolic cryptographic proof, certification or independent external review is claimed.

## Models and implementation correspondence

| Model operation / invariant | Implementation boundary / scope |
|---|---|
| Authenticate, Ready; Authentication | provider verification plus encrypted readiness, transport publication guards; assumes authentic TLS records and independently configured trust |
| Receive; Replay | engine directional sequence acceptance and atomic advancement; records carry an abstract session origin, direction and sequence |
| Receive origin check | authenticated TLS channel/session isolation; session IDs are abstract model names, not a new wire field |
| Close, Finish, Fail; SingleCloser, TerminalSticky | single-owner session closure and fail-closed terminal lifecycle |
| EventuallyTerminated | eventual failure/termination under weak fairness of the abstract failure action; assumes cooperative deadline enforcement |
| Workers Submit, Cancel, Complete; Bounded, Accounting | bounded per-lane admission retained until actual completion, including cancelled callers |

`formal/Session.tla` explores two independent sessions, two directions and sequence
numbers zero and one. Counter exhaustion disables further receive; no epoch/rekeying
is invented. Invalid authentication, wrong-origin and duplicate/out-of-order attempts
cannot dispatch under the guarded action. Rejected attempts are abstracted as
stuttering; the concrete implementation additionally fails affected sessions.
`Authenticate` assumes successful verified TLS Finished, mandatory policy and authorized
identity. The model does not establish those cryptographic assumptions itself.

`formal/Workers.tla` explores three lanes, two possible jobs per lane and one admitted
job per lane. Active means queued or executing, not necessarily an executing thread.
Cancellation changes waiter state without freeing admission. Completion and resubmission
are explored without a job-generation history. This model does not prove bounded
completion of an uncooperative worker or TLS/native operation.

Fair failure is an **assumption**, not a real-time bound. The lifecycle liveness
property does not model clocks, lock ordering, Python scheduling, close_notify, business
transaction completion, persistent replay rollback, revocation leases or lost storage.
Those retain concrete tests and documented operational assumptions. Deadlock detection
is disabled because terminal stuttering is intended; safety and temporal checks stay
explicitly enabled. No state constraints or symmetry reduction exclude executions.

## Reproduce

Use Java 21 and Python >=3.12. Download the official TLA+ tools release:

```sh
curl --fail --location --max-time 90 \
  https://github.com/tlaplus/tlaplus/releases/download/v1.7.4/tla2tools.jar \
  --output /path/to/tla2tools.jar
python tools/check_models.py --jar /path/to/tla2tools.jar
```

The runner verifies SHA-256
`936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88`
before execution. The upstream published SHA-1 is
`bee4a54f3ee3d4afc347c3240ec2d9e93b075104`; SHA-256 was computed locally
from that matched artifact. [Official release](https://github.com/tlaplus/tlaplus/releases/tag/v1.7.4)
and [TLC model documentation](https://dl.tlapl.us/tlatoolbox/doc/model/overview-page.html)
provide tool provenance and model-checking semantics. No runtime dependency is added.

One TLC worker, a 512 MiB Java heap and a 60-second subprocess deadline are used per
case. Logs and JSON are retained in `model-results/`. An unexpected exit, timeout,
parse error, wrong artifact or missing expected counterexample fails the command.
The separate mandatory CI job downloads the pinned jar, executes all six cases and
uploads evidence even on failure; it does not silently skip missing tooling.

## Local evidence, 2026-12-06

| Case | Result | Distinct states |
|---|---|---:|
| Session safety + fair-termination liveness | Complete, no violation | 2,304 |
| Workers bounded accounting | Complete, no violation | 125 |
| Disable authentication/origin/established guard | Authentication counterexample required and found | 4 |
| Disable sequence advancement/check | Replay counterexample required and found | 38 |
| Re-establish a terminal session | TerminalSticky counterexample required and found | 10 |
| Release admission on waiter cancellation | Accounting counterexample required and found | 8 |

See [machine-readable results](evidence/models.json). Deliberate mutations are generated
in temporary configurations; unsafe options are not production configuration. These
negative controls show the checked properties catch specific modeled defects, not
that every possible implementation defect has been modeled. TLC uses state fingerprints;
its reported collision estimate also bounds the strength of exhaustive-state evidence.

Next work: independent model review, explicit clock/lease and cancellation ownership
models, a documented implementation refinement relation, larger bounds and a separate
reviewed symbolic cryptographic model if needed. None are represented as completed.
