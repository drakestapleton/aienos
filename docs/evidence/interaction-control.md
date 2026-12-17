# Portable control admission and recovery

Use `make test-control` with the interaction baseline toolchain and the
Mac Evidentia binaries under `EV_BIN`. This is a policy library. It authorizes
proposals and settles observed outcomes. The owner still has to supply
trustworthy observations, dispatch the actual operation once, serialize
access, and persist authenticated checkpoints before an external write.

The scene owns one 17-word history per actor. It binds one immutable
payload to an operation ID. The trusted grant covers every proposal field,
an epoch and an exclusive expiry. Old IDs are spent even if the request is
cancelled. Changing an actor's request invalidates dependent readbacks.
A new inspection must reconcile uncertain effects. Prefer a native object,
then Accessibility, application semantics and finally a crop. A present
but ambiguous or sensitive entry stops that search.

## Evidence on 17 December 2026

The pinned MCP from the baseline compiled the replay and restart units.
Linux AArch64 replay exited 0 with empty stdout. Both Mac executables passed.
The first restart process emitted a 136-byte reservation. The second refused
duplicate dispatch, rejected a wrong object and a revoked epoch, then settled
by matching readback. Truncated and zero checkpoints returned 32 and 33.
The fixture assumes trusted storage and a separate high-water mark. It does
not implement an authenticated disk journal.

OM-3 Aegis cold lowering reproduced the replay bytes. Strict Inspector passed.
Weakening the freshness loop to check only the actor made the replay exit 11.
The baseline compiler identities apply. The portable tests include all twelve
operation classes, conditional undo and stale completion after cancellation.

The OM-4 policy capsule passed cap_check and cap_exec verification. A seeded
SHA-256 binder checked its proof digest and rejected a different proof (72).
The native kernel independently rebuilt from Evidentia 61ed15d6327b2b7d549f6ea6c8b55175175ea467
replayed five declarations with zero imports and zero axioms at the pinned
root in Makefile. A false projection failed with 76 and a damaged header
failed with 74. Control.stale models ix_current, Control.authority projects
the grant check in ix_allowed, and Control.noReplay uses the strict ID
comparison after ix_begin advances the high-water mark. Theorems concern
the admission conjunction only. Direct source refinement, concurrent
scheduling and OS effects remain outside the proof.

## Local SHA-256 identities

    c78eb6f2408f258cf02a79aa45bf852580e20b0857934e347bb8ef3f5adf279d  build/control/replay.om
    6296344f116ec88bc63fa719b484139bc92d54f74fa6ab08017846b4af16c190  build/control/replay.bin
    a12bd943e4bd62cb5dd1446b1a4f7409ee06a128b64c74bfe34394811af078ea  build/control/restart.om
    3df924ca218544be5c2730c780f3dfcba9969777ec5f9c44a274dc004723dc4d  build/control/restart.bin
    c5aa94e6ef53a067047e61dae548d5f4f10cc8b59dd4a65beb3f72727eb8f3e4  build/control/admission.omev2
    a7dbb2be1fad82857f84245cbba19fa329bd2bc4b0c23ee9025a4c7f138bdfea  build/control/admission.om4c
    74db908768c38b770d22edb6b584cac493aa48f3ccf7c9bd800d01dd8ce140cf  build/control/independent
