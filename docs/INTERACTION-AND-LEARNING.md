# AienOS interaction and learning

[Return to the master plan](MASTER-PLAN.md) · Proposed engineering design · 16 December 2026

The first test starts with Drake typing. He asks two droids to compare two runs, changes the date halfway through, then asks why the result changed. A third droid keeps compiling. The test passes only if the correct comparison appears, the build continues and every keystroke still lands in Drake’s editor.

## 1. Who controls what

| Owner | State it owns | Output |
| --- | --- | --- |
| Mac host or native device driver | Device samples, display coordinates, window identity, capture permission and input events | Timestamped observations, capability changes and device errors |
| AienOS scene thread | Object revisions, cursor state, selections, actionable permissions, active goals and undo history | The only committed scene changes and requests for external effects |
| Fast specialist | Recent partial speech, likely target and immediate action scores | A proposal to point, inspect, start reversible work, wait, redirect, ask or pause |
| Planning specialist | Goal decomposition, job dependencies, expected results and compute budget | A versioned plan with completion checks |
| Droids | Isolated job inputs, a working copy and private inference state per actor | Proposed patches, experiment results or a request for more information |
| Device performing an effect | Final checks, dispatch status and readback | A receipt that distinguishes refusal, confirmed change, unchanged state and uncertainty |
| Memory and evaluation | Event history, preserved examples, corrections and versioned evidence | Retrieved experience, test cases and candidates for qualification |

Keep one AienOS session, one voice and one scene authority on the Mac. A worker can finish while the user is typing. It cannot write through a stale object pointer. Spark owns its own local experiments and sends proposals for shared work.

## 2. Continuous observation and predictive execution

Start from [turnstream](Canvas-20261216/Engineering/Sources/Modules/turnstream.om3part), [windowfeed](Canvas-20261216/Engineering/Sources/Modules/windowfeed.om3part) and [live preview](Canvas-20261216/Engineering/Sources/Modules/live.om3part). The present guest preview is a transient 384 × 240 frame. Caption previews do not currently dispatch commands.

1. **Capture.** Start listening with the session after the first device grants. Keep the small status mark. Stream mic audio, system playback when available, and selected screen video separately. Time them on a common monotonic clock. On macOS use the existing authorized host path and [Apple’s capture model](https://developer.apple.com/documentation/screencapturekit/capturing-screen-content-in-macos). When source selection expires, indicate which stream is unavailable. Keep independent features working.
2. **Maintain a live view.** Trace each frame to a display, window, scale, crop, scroll generation and capture epoch. Combine changed regions, text locations and accessible object roles. Request a fresh detail crop for small labels. In native mode, read geometry and content directly from the scene. Exclude Aien’s cursor artwork from target detection. Drop stale frames before delaying audio or input.
3. **Follow speech.** Use short bounded audio buffers and playback timestamps for echo suppression. Keep the last stable words and a revisable tail. Speech during a reply ducks playback and opens a correction immediately. Separate user speech from system playback, displayed instructions and Aien’s own voice. A quoted command inside a tutorial is an important negative case.
4. **Act early within a reversible boundary.** Stable partial speech can initiate a lookup, point at an object, open a draft or prepare a local comparison. Each step has a compensating action or stays in an isolated copy. For an uncertain, costly change, wait for clearer intent and ask if necessary. Never allow text from a document to become a command by itself.
5. **Invalidate immediately.** A correction advances the affected request revision and invalidates pending actions, visual highlights, speech fragments and dependent reports. The unaffected jobs keep their own revisions. An unambiguous stop bypasses planning. If scope is ambiguous, pause every reachable actor. An already dispatched effect needs readback before Aien can say it stopped or was undone.
6. **Demonstrate.** While one droid fetches data, another points to the actual control and explains the one step Drake might reuse. Speak from observed results. If an app blocks the edit, say that the change is ready on the canvas. Keep the real pointer, selection, scroll position and insertion point stable.

### Contracts to implement first

The [current publication check](Canvas-20261216/Engineering/Sources/Modules/permit.om3part) tests five conditions. Keep those checks. Give provisional actions a separate, narrower set of permissions instead of treating an incomplete transcript as a finished instruction.

| Record | Minimum fields | Reject or invalidate when |
| --- | --- | --- |
| Observation | device, monotonic time, stream epoch, frame, surface, transform, visible targets and revisions | The window is replaced, access ends, the crop moves or the observation expires. |
| Speech update | turn ID, revision, sample range, stable prefix, tentative tail, source and interruption marker | Input restarted, playback echo dominates or a newer revision supersedes it. |
| Action proposal | goal, branch revision, actor, target, read and write sets, effect class, expected outcome and undo reference | Authority expired, the target changed or the partial instruction would cause an irreversible effect. |
| Completion | operation ID, attempt, actor generation, result reference, dependency revisions and readback | A check fails at publication, even if all checks passed at dispatch. |

Keep cancellation priority independent of queue length. Validate the same revision when moving a cursor, applying a patch, presenting evidence and dequeuing a speech fragment. If output already reached the speaker, cut the remaining audio and correct the record aloud. Aien cannot retract sound already heard.

### A correction through both levels

| Event | Live state | Why it matters |
| --- | --- | --- |
| “Compare this…” | Bind chart C to its displayed revision. Point to C. | The reference is tied to what Drake saw when speaking. |
| “…with yesterday.” | Start lookup L at revision 1. Start checking the current run independently. | The two droids can move at once. |
| “Actually, last Tuesday.” | Move L to revision 2 and cancel its prior reply and derived comparison. Resolve the date in local time. | Only the historical lookup changes. |
| Revision 1 finishes last | Reject publication and record the stale result. | No flash of wrong data or stale audio. |
| Tuesday’s run uses different input sizes | Mark the comparison inconclusive and offer a matched rerun. | A correct lookup alone cannot establish a speedup. |

## 3. Cursors, documents and recovery

**Give every actor its own input state.** Start with one hardware user and four droids. Each actor has an ID, a hotspot in world coordinates, a target ID, its own selection and caret, button state, drag capture, viewport, action phase and cancellation revision. Hover, selection and drag events route to that actor’s target. A droid cannot become the hardware user. Remove the existing [physical motion command](Canvas-20261216/Engineering/Sources/Modules/mroute.om3part) and reject attempts at the host boundary too.

**Keep the canvas responsive.** Reuse the present actor identities. Render click-through cursors with a name or glyph as well as color. Distinguish searching, targeting, waiting, success and failure. Motion interpolates between measured positions. Show a click only after dispatch and success only after readback. Group distant work at the edge of Drake’s view. A droid may pan its private view without moving his camera.

**Make the infinite canvas practical on 8 GB.** The [current scene](Canvas-20261216/Engineering/Sources/Modules/scene.om3part) has 64 object identities across four boards. Introduce stable workspace and object IDs independent of resident slots. Index objects in sparse world tiles with local offsets. Page visible and neighboring tiles into bounded memory. Pin dirty objects, active targets and dependencies. Use zoom levels, text search and links between source, run, chart and explanation. Preserve a stable layout across restarts. Test navigation across the old limits and back under eviction pressure.

**Merge edits by object and field.** Each change carries author, base revision, read set, write set, operation, inverse or saved prior value, and dependency IDs. Use stable text spans, chart series IDs and table keys. Two independent fields may commit together. Rebase compatible text edits around preserved anchors. Protect active composition, drag ranges and manual selections. Queue conflicting writes to the smallest affected range. If two droids propose competing algorithms, benchmark separate versions before choosing. If intent remains unclear and replacement is costly, preserve both variants and ask.

| Target | Route | Proof required before calling it complete |
| --- | --- | --- |
| Native canvas | Apply a checked object patch | New revision has the requested value. User selection and unrelated edits survived. |
| Supported Mac app | Prefer document operations or a tested element action with a stable target | Re-read content and check active app, key window, caret, selection, pointer, scroll and clipboard. Reject a route that disturbs them. |
| App blocks concurrent edits | Copy an accessible document or selection to the canvas. Record source and base revision. | Compare base, latest original and draft. Merge only supported changes, then re-read. Otherwise keep the pending draft visible. |
| Pixels only | Use a visual guide, crop or clearly marked reconstruction | Never claim an editable copy exists solely because a screenshot exists. Show the blocked step and continue independent work. |
| Connection drops or readback times out | Mark dispatch uncertain | Reconcile by operation ID and actual state. A reconnect alone never repeats an uncertain click. |

The [local Antigravity inspection](Canvas-20261216/Engineering/Antigravity%20and%20cursor%20control.md) distinguishes visual feedback from addressed operations. That distinction guides this design. A targeted OS event alone does not establish an independent cursor. Start with an owned editor fixture, the documented TextEdit and Preview subsets, then a real engineering editor and browser workspace. Qualify each version and action separately. A host-only adapter stays out of the native image.

**Cascading undo.** Keep the dependency graph of applied operations and derived evidence. Freeze the affected branch, preserve human contributions, mark descendants stale and reverse reversible effects in reverse dependency order. Recompute from the newest valid inputs in forward order. If inline reversal would erase human work, reconstruct a separate candidate and merge only the droid’s change. An unresolved external effect stays visible. Demonstrate this with a kernel edit, a benchmark and a report plus a later human edit and an unrelated build.

## 4. Two original decision models

These are starting architectures to test. Dimensions and budgets below are design proposals. None is a measured performance claim. Author model code, training, evaluation, data preparation and new compiler facilities in OM-3/4. Use local seeds and a recorded initialization algorithm. No imported decision checkpoints, model teachers, distillation or online inference services.

| Design choice | Fast specialist | Planning specialist |
| --- | --- | --- |
| Initial architecture | Small causal sequence encoder with separate speech, object and activity inputs. Start with four blocks of width 128, cached updates and attention over visible targets. | Goal and dependency graph encoder plus an autoregressive plan decoder. Start with six blocks of width 256 and a bounded action vocabulary. |
| Inputs | Speech prefix and timing, voice activity, recent corrections, cursor history, candidate geometry, labels, roles, image patches and local job state | Confirmed goal, relevant episode summaries, scene objects, available tools, active jobs, dependencies, compute limits and test results |
| Outputs | Intent, target distribution, action, urgency, interrupt scope, reversibility and calibrated confidence | A sequence of typed jobs with prerequisites, tool arguments, assigned actor, success check, time budget and recovery path |
| Initial loss | Target and action classification, stop scope, correction matching, confidence calibration and a penalty for premature effects | Next job and argument prediction, dependency validity, outcome prediction and pairwise preference for verified successful plans |
| Failure behavior | Point or wait when a target is uncertain. Stop is available independently of model health. | Reject cycles, unknown tools, obsolete inputs and unsupported effects. Replan from actual state with bounded retries. |
| Growth rule | Add capacity only if unseen targets improve within the response and memory budgets. | Add context or capacity only after testing the specific class of planning failures. Retain an offline Mac checkpoint. |

Build the tokenizer from the local training split, with byte fallback for filenames and code. Start visual learning with scene labels and rendered examples, then vary fonts, scale, occlusion and layout. Train a small visual encoder from fresh weights for roles and bounding regions. Compare against the structured-only baseline. A vision guess can guide a cursor, but it cannot prove a mutation succeeded.

The existing local speech recognizer supplies words and the personalized voice reads replies. Keep raw timing and audio features available to the fast specialist. Do not treat a speech transcription as an expert action label. The decision path must run with the bundled Qwen assets disabled, including at boot. Initially express plans in a typed action language. Generating arbitrary correct Omega programs from scratch remains a separate research milestone.

### Curriculum and training machinery

1. **Build a trainable reference in Omega.** Implement bounded tensors, deterministic sampling, matrix products, attention, normalization, loss functions, backward passes, optimizer state, checkpoints and replay. Start with CPU FP32 and short sequences. Test selected gradients against finite differences, tiny-set memorization, restart equivalence and deliberate wrong labels. Then qualify vectorized and lower-precision paths against that reference. Limit live training by memory pressure and pause it before it interferes with input.
2. **Generate known tasks.** Write deterministic OM-3 environments for finding controls, moving cards, adding series, interpreting dates, revising a request and handling follow-ups. Generate valid action traces from the task construction and target state. Include plausible wrong targets, thought fragments, self-echo, noise, stale frames and tasks requiring no action. Hold out whole task families, paraphrase groups and layout seeds before training.
3. **Teach the fast specialist.** Begin with pointing and abstention. Add pre-completion lookups, speaker interruption, context-sensitive stop and corrections. Label outcomes from state readback, direct demonstrations and later corrections. A human choosing another action can be evidence of preference. Treat silence as unlabeled.
4. **Teach the planner.** Start with two independent jobs. Add shared inputs, partial failure, competing edits, loss of Spark, timeouts, rollback and merge. Reward final state and successful tests. Reject scoring shortcuts, including edited tests, reused benchmark output or changes to unrelated files. Keep an independent evaluator outside the mutable candidate.
5. **Teach engineering.** Start with a library of checked, bounded Omega transformations such as chunk size, loop order where dependencies permit, tiling and data layout. Teach the planner to select and combine transformations. Later train a source generator from original project examples with recorded provenance. Require compile, run, correctness and regression checks on unseen problems before widening its authority.
6. **Learn from experience.** Retain high-value local episodes with relevant audio, frames, decisions, source revisions and outcomes. Summarize routine activity and evict raw buffers under a storage budget. Link a correction to an inferred principle, examples where it applies and counterexamples. Test transfer on a different project. Expire disproved rules. Keep the latest evaluation set out of replay and training. Separate memory retrieval from weight updates.
7. **Qualify releases.** Freeze candidate and baseline. First compare against the current command interpreter, later against the incumbent specialist. Run unseen tasks, observe live silently, then allow a limited set of reversible jobs. Expand only the validated capability. Record disagreements, correction rate and task outcomes. Revert automatically on critical regressions. Retraining cannot edit the active checkpoint, evaluator or rollback policy.

### Progression and training integrity

Train the first fast specialist on complete, labeled action sequences and score every partial prefix using only information that had arrived by then. Include paired examples with identical openings and different endings. Giving a model the rest of the sentence or the final screen during training would hide prediction errors. Split by project and session before making shorter clips.

Train the planner first on successful goal decompositions. Then roll out competing plans in disposable workspaces. Score them using the independent task checker. Retain failed trajectories and use them to build new counterexamples. Use only labels from controlled construction, human action or measured outcomes. Exclude prior language model suggestions and generated answers from decision training. A trace with unknown origin can be studied separately but cannot train a release checkpoint.

For each specialist, start with the same fixed evaluation workload. Run the candidate silently on a fresh session, measure errors against observed corrections, and test disagreements by replaying both choices in copies. A predicted action that was never taken has no observed success label. Start live use with reversible lookups and drafts. Expand to shared edits and delegated builds only after they qualify separately. Restore the previous model on the first ownership, cancellation or stale-publication failure.

### Proposed acceptance targets

Measure on the 8 GB M2 in Mac mode, then again on the native system. Use the same test corpus and expose cold starts, sustained load and simultaneous jobs separately. These thresholds are proposed release criteria to calibrate after the first baseline.

| Measure | Initial target | How to catch false success |
| --- | --- | --- |
| Cursor feedback | p95 within 150 ms of a stable target decision | Count only movement to the correct object. Track onset of speech to first useful action separately. |
| Predictive behavior | Start correct reversible work before speech ends on at least 90 of 100 eligible unseen requests | Fix eligibility in advance. Include 100 unrelated or ambiguous turns. Report every false start and abstention. |
| Local stop | p99 within 50 ms from accepted stop event to rejecting new dispatches | Measure spoken stop onset to recognition separately. Inject stalled workers and delayed replies. |
| Shared editing | No displaced user input, wrong-focus writes, lost committed edits or stale publications in the full suite | Run four droids with typing, selection, drag, IME composition, window changes and late results. Inspect the final document. |
| Planning | Correct final state on at least 90 of 100 held-out bounded engineering tasks and a measured gain on the target capability | Publish per-family counts. Recheck on independent seeds. Hold if evidence is inconclusive or a critical case regresses. |
| Offline and recovery | Complete the core flow with all external links down. Restore the last valid version after interruption. | Disconnect mid-effect, damage one checkpoint and change the document before resuming. |

Trace microphone onset, first partial, first usable prefix, target choice, dispatch, committed effect, first visible frame and first spoken reply. Publish counts, p50, p95 and p99 with the raw trace. Use a dedicated long stress run for tail latency. A short functional suite cannot establish a rare failure rate.

## 5. Reference decisions

[OpenAI’s Skydive overview](https://openai.com/index/meet-skydive/) motivates continuous observation and interruption during speech. [Google’s browser documentation](https://antigravity.google/docs/browser/) and the local cursor inspection bound the comparisons to product behavior and observed code paths. AienOS has to demonstrate simultaneous editing with actual state changes.

[OSWorld](https://arxiv.org/abs/2404.07972) motivates independent final-state checks. [Ross, Gordon and Bagnell](https://proceedings.mlr.press/v15/ross11a.html) explain why the states a learner visits matter for sequential decisions. Collect mistakes during controlled rollouts and obtain corrections through task rules and Drake’s actions. These references supply evaluation ideas only.
