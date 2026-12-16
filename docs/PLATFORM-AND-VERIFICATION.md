# AienOS platform and verification

[Return to the master plan](MASTER-PLAN.md) · 16 December 2026 · Physical MacBook startup remains unverified

## Evidence as of planning

| Evidence | What it establishes | What remains open |
| --- | --- | --- |
| Read-only machine check | Mac14,2, Apple M2, eight CPUs reported, 8 GB, macOS 26.6.2 build 25G83 | Native AienOS memory use, power draw, latency and sustained operation |
| Installed app hash | The installed Mac executable matches [build 7](Canvas-20261216/Engineering/Checks/Readme.md) | Live owner speech and unrestricted foreground collaboration were outside those fixture checks. |
| Image identity | The guest inside the installed app and the staged J413 AIENOS.EFI have identical SHA-256 digests in this check. | The [previous archive report](Canvas-20261216/Engineering/Checks/Same%20image.md) covers the other containers. Recheck all on each release. |
| [Virtual boot records](Canvas-20261216/Engineering/Checks/Boot/v060/Readme.md) | Virtual firmware, synthetic speech, storage recovery, pointer tests and damaged images have recorded results. | Virtual controllers and a supplied board description cannot establish physical J413 support. |
| [Driver experiment](Canvas-20261216/Engineering/Hardware/Driver%20lab/Readme.md) | A separate experiment used an Alpine Asahi kernel and virtual devices. | Keep this as reference evidence. It does not qualify any native Omega driver. |
| Read-only internal drive check | macOS, iSC and Recovery containers were present. No separate AienOS partition appeared. | No installation validation, disk change, startup-policy change or physical test was performed. |

### Reproducibility anchors

| Item | SHA-256 |
| --- | --- |
| Installed AienOS Mac executable | `25bf311dab34269d548cf9110a4db0b7d85f87ce8c893aa0b6473899816786cb` |
| Installed guest and staged J413 payload | `1600db168d52aa436ae1db3da752d233135426076a5acbcfec56b0960ed64b65` |
| Local Mac omc, measured | `31e72871859828e19493d7395b9c70ff52e6f318bf1a8739863536d1897e2a72` |
| Harness compiler expected by PIN at omega-mv 6c562dd1 | `34d611ca0415eab1728d3234911d90e74af17ba9ab0c581d559f48274d7ca6d3` |

The host executable, operating image and small loader serve different purposes. Compare the corresponding artifact across builds. Model files and the personalized voice have separate identities. Keep those private.

## 1. Restore a reproducible Omega build

Use the archived [host](Canvas-20261216/Engineering/Sources/Host/twinmac.om3), [guest](Canvas-20261216/Engineering/Sources/Guest/twing.om3), [loader](Canvas-20261216/Engineering/Sources/Boot/utwing.om3), [compiler extensions](Canvas-20261216/Engineering/Sources/Compiler/) and [packer](Canvas-20261216/Engineering/Sources/Boot/twinpack.om3) to reconcile the active source tree before editing. Preserve the release snapshot and both old workspace saves.

1. Identify the maintained owner of each source and its exact revision. If a unit exists only in the private snapshot, recover its source, assembly order and test inputs into the appropriate existing private project. Exclude audio, personal profiles, private logs and packed assets from code history. Keep unrelated changes untouched.
2. Record the compiler pin, target, source manifest, native checker, inspector coverage and static allocation map. Run the actual assembled units. The [release notes](Canvas-20261216/Engineering/Checks/Readme.md) record register exhaustion for the guest, a missing host extension and a loader reserve limitation in the stock compiler. Reproduce each failure in isolation. Use the appropriate seeded NG paths to establish a working baseline.
3. Write first-party source, tools, generated test programs and training code in OM-3/4 only. Use native OM-4 evidence and Evidentia for supported obligations. The old build reports older generated intermediate syntax. Require a direct OM-3 to typed IR path for the final toolchain. When a capability is missing, add it in Omega with small positive and failing fixtures. No Lean, handwritten older Omega or foreign implementation wrappers.
4. Prioritize typed calls, bounded allocation, spilling, explicit target layouts, atomics and callback ownership. Document acquire, release, relaxed and failure ordering separately. Check native encodings and optimizer behavior and run reentrancy, thread reuse, overflow, late completion and teardown tests. The [virtual CPU port](Canvas-20261216/Engineering/Sources/Modules/smport.om3part) already gives x27 a per-CPU meaning. Keep Mac callbacks, guest workers and Spark ABI contracts separate. Measure thread identity and page geometry on each target. Avoid a blanket register change.
5. Rerun the recorded Mac fixture suite, restore a synthetic prior save, replay the multi-turn guest, and demonstrate rejection of a damaged payload and stale completion. Keep previous binaries available until recovery from an interrupted upgrade succeeds. A changed hash needs a source or packaging explanation.

**Execution boundaries.** The scene thread owns publication and UI state. Device callbacks copy bounded data into preallocated queues. No inference or disk I/O in callbacks. Coalesce replaceable frames and motion. Preserve button transitions and cancellations. On overflow invalidate affected gestures, release virtual drag capture and resample. Give cancellation its own path even with full queues. Tag reusable buffers with generations and drain callbacks before freeing them.

## 2. Engineering workspace and execution isolation

- **Editor and project.** Introduce durable source objects, per-actor text anchors, diagnostics, diff, test targets, output traces, benchmark charts and links to receipts. Start with a small numeric kernel and one known input. Keep generated changes in an isolated revision until they pass.
- **Compiler as a local capability.** Package an OM-3 frontend and a bounded target emitter usable inside the guest. Measure memory use before loading a planner and compiler together. If the full compiler cannot fit, build a bounded subset for initial tasks and expose unsupported constructs clearly. The complete engineering release requires the planned project corpus. Mac and Spark compilation give comparison evidence only.
- **Runner.** Give generated work a separate address space, a limited input/output buffer, a deadline, memory budget and explicit capabilities. Enforce writable versus executable mappings and instruction cache synchronization. Grant no raw device, workspace, model or installer access. Until isolation is demonstrated, keep executable experiments on disposable test systems. Trap, timeout, bad output, stale code and attempted writes outside the assigned region must preserve the session.
- **Qualification.** Freeze independent reference outputs and allowed numerical tolerances before benchmarking. Include edge sizes, nonaligned lengths, bad inputs and representative workloads. Randomize baseline and candidate order. Record warmup, raw timing distributions, power state, device, memory pressure and end-to-end response. Demand a repeatable workload gain beyond measured noise with no unacceptable regression. A candidate may be qualified for overnight compute only.
- **Switching.** Store the device, feature set, workload shape, numerical contract, build hash and qualification record for each variant. Choose among qualified variants at job boundaries. Require sustained evidence before switching again. Observe rollback after overload and inject an incompatible checkpoint. Treat system kernel and driver changes as isolated boot candidates subject to the separate hardware process.
- **Independent verification.** Keep the original workload, oracle, timeout and promotion rules outside droid write access. Verify the measured artifact is the one selected. Do not give a task credit for changing the benchmark. Report negative or inconclusive results in the morning alongside improvements.

## 3. One system across the MacBook and Spark

The Mac owns interactive devices and the displayed workspace. Spark owns its local job log and experiments. Each can operate offline. Replicate objectives, dependency records, patches, receipts and selected checkpoints between paired owner devices. Keep TypeWhisper originals and fitted speaker material on the authorized Mac. Continuous screen and audio streams stay local by default. No hosted model or third-party telemetry is required.

| Record | Required content | Rule |
| --- | --- | --- |
| Objective | Origin device, unique ID, parent goal, revision, instruction, constraints and stop state | A correction supersedes the affected branch. Keep concurrent objectives. |
| Job | Semantic operation, input hashes, dependencies, hardware needs, resource budget, expected result and attempt ID | Retry only after checking the prior attempt. |
| Effect | Stable operation ID, issuing actor, current authority, target revision, argument digest and deadline | Recheck against the destination’s current state immediately before dispatch. A lease cannot outlive its session. |
| Receipt | Operation ID, actual target, before and after evidence, outcome, provenance and compensation reference | Persist intent before dispatch. Resolve uncertain outcomes through readback. |
| Checkpoint | Model or kernel identity, parent, training data lineage, evaluation set, device qualification and rollback version | Exchange candidates, independently qualify where used and preserve divergent versions. Never average divergent weights automatically. |

**Transport.** Evaluate the existing omega-link pairing and receipts before extending the protocol. Start with an outbound Mac session to a paired owner node. Negotiate versions and capabilities. Authenticate direction, session, operation, sequence, scope and payload. Use separate priority for cancellation and heartbeats. Test replay, wrong peer, corruption, stale authority, reordered acknowledgments, table exhaustion and network partitions. No new message number, record size, server port or functioning integration is assumed.

**Overnight operation.** Replicate the work graph while the Mac is still awake. Before sleep, checkpoint edits, send the remaining objectives and record which handoffs were acknowledged. Abrupt sleep must also be recoverable from the last durable checkpoint. On Spark prioritize unfinished goals by expected benefit, remaining cost and uncertainty. Follow the shared GB10 queue and live hardware rules. Save progress and yield to other owners. No GUI session or Mac libraries are required on Spark.

**Reconnect.** Exchange per-device progress markers and missing records. Apply stops and revised instructions before releasing queued effects. Detect conflicts by common ancestry. If Spark adopted a now-abandoned experiment, preserve its evidence, retire the conflicting selection and resume from the last compatible version. Distinguish “stop sent” from “stop confirmed.” A disconnected device can act only on information it has received.

**Wake test.** Drop the link during a job, correct the objective on the Mac, allow Spark to finish the original experiment, then reconnect twice. Require one reconciled result, no duplicate effects, retained evidence and an accurate spoken briefing. If offline at wake, identify the last verified update and continue locally.

## 4. Physical MacBook Air M2 path

The [J413 readiness report](Canvas-20261216/Engineering/Hardware/Boot%20readiness.md) names the controllers and distinguishes physical observations from virtual trials. Its previous space snapshot is stale. The new read-only APFS report gave 494,384,795,648 bytes current, 464,896,655,360 recommended minimum and 69,256,085,504 free at inspection. These readings fluctuate. They are insufficient to certify an install. Recheck the [capacity fixture](Canvas-20261216/Engineering/Checks/Boot/Capacity/Readme.md) against the actual installer and final payload, firmware, personal assets, growth and recovery needs.

Keep the shared AienOS executable, its checking loader and platform startup components distinct. The existing distribution uses third-party boot components. Treat those as documented platform dependencies. A requirement to replace those components would add a separate Omega bootloader project. The final native runtime must operate without macOS, Linux services or a companion voice process.

| Stage | Work in dependency order | Evidence required to move on |
| --- | --- | --- |
| H0 · Virtual recovery | Rebuild the distribution from a manifest. Recheck wrapper sizes, entry points, model resources and board IDs. Boot with two virtual firmware setups. | Reject truncated, enlarged, altered and mismatched images. Recover prior workspace after a torn save. Repeat on a cold start. |
| H1 · One-time physical startup | Confirm board, firmware pairing, backed-up data, power, restore path, sufficient space, local owner and explicit hardware window. Keep the Mac’s existing startup and recovery paths. | Reach the actual J413 board, display identifying evidence, interact with a keyboard and return to macOS. Record failures. End before any unqualified device writes. |
| H2 · Independent runtime | Inventory the memory map, reserved firmware ranges, device tree, timers, interrupts, CPU startup and thermal telemetry. Keep the firmware-assisted UI until the alternative is recoverable. | Prove memory isolation, fault reporting, watchdog, bounded interrupt handling, timekeeping and recovery. Demonstrate operation after firmware boot services end before claiming an independent kernel. |
| H3 · Display and input | Bring up the firmware framebuffer first. Add display handoff, scaling, DART mappings and DCP support as required. Start with wired input, then DockChannel MTP keyboard and trackpad. | Verify cursor hot spots, two-finger interaction, drag, hotplug, palm rejection and input loss on actual hardware. No stuck buttons or lost typing under load. |
| H4 · Storage and power | Start with isolated disposable media. Add native storage queue management, power, battery, thermal limits, orderly shutdown and wake. Keep macOS volumes outside the AienOS workspace. | Cold recovery after interruption, bounded writes and checksum checks. Demonstrate safe idle and load behavior before unattended use. Preserve the prior boot and save generation. |
| H5 · Voice | First qualify a wired USB headset and duplex audio. Then qualify the internal microphone and output separately. The J413 report identifies AOP, MCA2 and codec dependencies. | Verify capture, playback, echo suppression, interruption and silence on device loss. Keep built-in speakers disabled until board-specific protection and thermal behavior are independently qualified. |
| H6 · Connectivity | Start with a supported wired route, then wireless networking. Qualify device firmware handling, reconnect, pairing and sleep recovery. Bluetooth and GPU acceleration get separate tests. | Prove the disconnected engineering loop first. Then pass the paired Spark test without hosted infrastructure. CPU rendering remains available until acceleration qualifies. |
| H7 · Daily session | Run the full engineering workflow from native startup with multiple droids, speech, saved work and recovery. | Reboot, restore, rerun the comparison, suspend and wake, reconnect Spark and return safely to the alternate startup. Record each device and missing capability. |

[Apple’s startup policy](https://support.apple.com/guide/security/startup-disk-security-policy-control-sec7d92dc49f/web), [Asahi’s platform notes](https://asahilinux.org/docs/platform/quirks/), [M2 status matrix](https://asahilinux.org/docs/platform/feature-support/m2/) and [speaker engineering notes](https://asahilinux.org/docs/sw/audio-userspace/) guide the physical plan. They cannot confer qualification on AienOS drivers. Installed macOS metadata is useful for identifying devices and dependencies. Implement the interfaces in Omega and verify them independently.

Physical installation, firmware, boot-variable, partition, key and security policy operations remain outside this planning session. A physical hardware window and owner action are required before installation. All other planning and virtual work can progress independently of that window.

## 5. Release evidence and fallback

Every proposed gate gets its own append-only receipt. Include revision, manifest, compiler and executable hashes, model seed and checkpoint, target, environment, test inputs, expected state, actual outcome, elapsed time, raw results, negative control and rollback outcome. Label host, virtual, simulated, historical and physical evidence separately.

Extend the [existing finite OM-4 checks](Canvas-20261216/Engineering/Proof/Scope.md) to cover request freshness, actor ownership, cancellation, stale patch rejection and publication. Keep a broken case for each property. Native proof coverage of a bounded predicate does not establish framework behavior, model accuracy, concurrency or board safety. Record unsupported obligations and test the executable independently.

Use PASS only after the target and negative controls succeed. Other outcomes are FAIL, NOT_RUN, BLOCKED_HARDWARE, BLOCKED_OPERATOR and MISSING_IMPLEMENTATION. Bound each build and fixture. Checkpoint long workloads in bounded intervals. After two equivalent failures, isolate the smallest failing case. Preserve the failing receipt and re-run the smallest dependent set after a fix.

For future repository changes follow each project’s review rules, inspect complete compile and Inspector coverage, lint receipts, verify digests and confirm the authorized Interplane landing. Keep private snapshots, models and personal logs local. Maintain separate reversible pointers for workspace data, software release and model versions. Test a combined failure before relying on rollback.
