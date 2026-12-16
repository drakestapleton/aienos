# AienOS engineering master plan

Drake wants to talk naturally about what he sees on his MacBook, especially when he is stuck and cannot name the feature he needs. What he values in Skydive is seeing navigation begin as he speaks. Aien should go further by letting several droids work simultaneously with independent cursors while Drake continues his own work.

**First delivery.** Prove the full interaction on the existing Mac build with the network disconnected. Drake keeps typing while two droids compare runs. He changes his mind mid-sentence. Only the corrected result reaches the canvas and his ears. Introduce a delayed result on purpose and prove it cannot overwrite the correction. Start with controlled inputs and a deterministic test driver so model training can use the same scene later.

**End state.** Boot this MacBook directly into one AienOS image, write and run an Omega kernel on the infinite canvas, compare competing implementations, save and recover work, then reconcile experiments with Spark. The everyday experience must work offline. The physical installation and model training are future work.

## Engineering specifications

- [Interaction and learning](INTERACTION-AND-LEARNING.md) covers audio and screen streams, cursor routing, document merges, model architecture, training data, evaluation and proposed performance targets.
- [Platform and verification](PLATFORM-AND-VERIFICATION.md) records measured hashes, toolchain gaps, isolation, Spark handoff, J413 drivers, recovery and evidence requirements.

### The path from speech to a verified result

```text
  Microphone       Live screen       Human pointer and edits
       |                |                      |
       +----------------+----------------------+
                        v
             Shared view of current work
                 |                 |
                 v                 v
        Fast specialist       Planning specialist
       point, redirect, stop   assign, compare, revise
                 |                 |
                 +--------+--------+
                          v
            Check target and request revision
                          |
           +--------------+---------------+
           v              v               v
     Native canvas   Supported app   Parallel draft
           |              |               |
           +--------------+---------------+
                          v
            Verify effects and record undo
                          |
                Speak, show, remember
```

The physical pointer remains Drake’s input throughout. Stop can cancel work locally even if inference stalls. Spark may take jobs from the planner, but no network round trip sits between a stop and the local pause.

## Implementation sequence

These are proposed engineering milestones. Their tests remain to be run. Each milestone has a dependency and an observable exit. The product decisions below are settled. The initial model sizes, performance targets and component boundaries are proposals to validate against the first baseline.

| Milestone | Depends on | Deliverable and exit test |
| --- | --- | --- |
| M0 · Recover the baseline | Existing private build | Reconstruct the shared image from pinned source. Run the Mac fixtures and both virtual starts on disposable state. Account for every compiler exception. Damaged input must be rejected. |
| M1 · Own the input state | M0 | Separate one human cursor and four droid cursors. Give each its own target, caret, drag state and job revision. Trace a human typing during two independent edits. Attempts to move the human pointer must fail. |
| M2 · Act during speech | M1 | Route live speech prefixes and screen changes into reversible work. Test a mid-sentence correction, barge-in, contextual stop, delayed results and speaker echo. Include an owner microphone trial in addition to synthetic speech. |
| M3 · Work in Mac apps | M1 and M2 | Qualify document and element operations per app. When blocked, stage a parallel draft. Merge a title edit and a new chart series. Preserve overlapping edits, uncertain effects and the user's clipboard. |
| M4 · Expand the canvas | M1 | Migrate prior saves without losing the originals. Page objects beyond the current four boards. Demonstrate linked changes, independent views, search, undo across dependencies and crash recovery. |
| M5 · Execute Omega projects | M0 and M4 | Compile and run an original OM-3 program in isolation. Show diagnostics, a trace, a source diff and verified output. A trapped, runaway or invalid program cannot damage the workspace. |
| M6 · Train immediate decisions | M1 and M2 | Train the first original fast specialist on controlled examples. Beat the fixed interpreter on unseen target and correction cases. Check abstention, latency and physical input ownership before silent observation. |
| M7 · Train planning | M4, M5 and the training facilities from M6 | Train the original planner on dependency graphs and verified outcomes. Recover from a failed compile, obsolete result and conflicting edit. Pass the disconnected two-specialist test with Qwen disabled. |
| M8 · Learn continuously | M3, M6 and M7 | Preserve useful examples, summarize routine activity and test transfer of one correction to a new task plus a counterexample. Demonstrate silent comparison, limited activation and automatic specialist rollback. |
| M9 · Continue across devices | M4 and M5 to begin, M7 for autonomous scheduling | Hand off experiments to paired Spark, work independently through a partition, reconnect twice and reconcile a changed objective. No duplicate effect. Give a briefing that distinguishes confirmed results from pending work. |
| M10 · Improve AienOS overnight | M5, M8 and M9 | Generate competing kernel implementations, qualify each on its target hardware and switch at a workload boundary. Reject an incorrect fast variant. Restore the previous implementation after an induced regression. |
| M11 · Qualify standalone engineering | Hardware H0–H7 and M1–M10 | Reproduce the engineering session after a physical J413 boot without macOS. Complete the offline case, recover after restart, then demonstrate Spark reconciliation. Publish separate outcomes for each driver and mode. |

**Parallel work.** After M0, start the virtual and driver work in H0–H7 alongside the product milestones. After M1, the interaction work and canvas work can proceed independently. M6 can begin before the full engineering workspace is ready. A failed physical test must not hold up training, recovery, host control or virtual tests. Real hardware activation stays subject to its own readiness checks.

### The first build to try

| Step | Action | Required observation |
| --- | --- | --- |
| 1 | Open a disposable engineering report containing a chart and three dated runs. Keep Spark offline. | Record the active editor, caret, keyboard focus, hardware pointer and baseline content. |
| 2 | Continue typing while saying “Compare this with yesterday.” | Two actor IDs perform different operations. Each cursor points at its real target. The editor receives the exact typed sequence. |
| 3 | Say “Actually, last Tuesday” before the first lookup returns. | The old lookup becomes obsolete. A delayed completion cannot speak, redraw or commit. |
| 4 | Ask “How did you do that?” | One cursor shows the relevant control while Aien briefly explains the action and links the source runs. |
| 5 | Say “Stop” and then “Undo that.” | Stop the relevant work, reverse the droid’s comparison and preserve the user’s text. Repeat with ambiguous scope and an unrelated active job. |
| 6 | Repeat in a Mac app that blocks the edit. | The working draft is visible and clearly identified. No fake success, focus theft or physical click. |

Run the scenario first through an instrumented scene, then through the real microphone and display, and finally through the trained models. Each run has its own result. Scripted success does not qualify learned judgment.

### Component ownership

Preserve one private product and use the existing projects for reusable work. These are proposed integration points. Verify active ownership and exact source revisions at M0 before edits.

| Owner | Responsibility |
| --- | --- |
| AienOS image and Mac host | Scene, engineering objects, cursor compositor, device adapters, speech, task lifecycle, local inference, package and recovery |
| omega-mv | Native OM-3 lowering, memory ordering, bounded execution, target emitters and device primitives |
| omega-droids | Reusable actor and task semantics, action fixtures and tested controls integrated into the image. Preserve existing voice edits. |
| omega-helix | Original tensor and training operations, checkpoints, replay, evaluation and promotion evidence |
| omega-link and omega-fleet | Authenticated synchronization, resource scheduling, task leases, receipts and remote stop confirmation. No macOS dependency on Spark. |
| Local memory, Inspector and Evidentia | Searchable episodes and correction history, complete source coverage checks, native OM-4 obligations and counterexamples |

### First autonomous assignment

Use a real AienOS workload for the first overnight trial. A proposed starting point is the audio frame conversion that feeds speech recognition. Capture the current output and timing on a public or generated test clip. Preserve the reference, compiler settings and held-out clips.

| Role | Concurrent work | Evidence passed onward |
| --- | --- | --- |
| Droid 1 | Reproduce the existing path and isolate where time goes. | Reference output, frame timings and edge cases |
| Droid 2 | Develop a bounded scalar variant that reduces copying. | Source patch and results in its own workspace |
| Droid 3 | Develop a vectorized variant for the selected CPU. | Target feature requirements and a separately tested patch |
| Droid 4 | Run immutable checks and link the evidence to the canvas. | Output comparison, missed audio deadlines, speech response and rollback results |

Check empty, short and split buffers, channel changes and device loss. A faster isolated loop that drops samples fails. If this path has no meaningful bottleneck, report that result and choose the next measured bottleneck. Keep the Mac candidate pending if the Mac slept through target verification. The next classes of work are model inference and training kernels, GPU implementations on separately qualified hardware, and native scheduler and driver improvements.

### Release boundaries

- **Interactive Mac build.** Require M0–M4 and successful owner-device interaction tests. Mark scripted or limited capabilities explicitly. A demonstrated Mac workflow can ship before the independent OS.
- **Autonomous engineering.** Require M5–M10 with device-specific evidence. A new specialist takes control only within its qualified area. If general planning fails, retain the known command path and continue collecting failures.
- **Standalone daily use.** Require M11. A virtual boot, a real firmware screen and a full native session are different results. Retain a tested route back to the known working environment.
- **Engineering priorities.** Fund the cursor and voice correction test before larger model runs. Prove an isolated local compilation before giving droids authority to execute generated code. Establish reliable input, thermal monitoring and recovery before unattended hardware trials.

## Experiences to test

### First native canvas session

The first complete workflow after booting directly into AienOS is engineering an Omega program. Drake writes code while one droid tests an improvement and another visualizes the results. All three work on the same canvas with independent cursors.

For example, Drake says, “Show me why that kernel is faster.” Aien connects the changed code to a comparison of the original and candidate runs. Drake can keep editing, ask the droids to try a different approach and see the comparison update after they compile and run the new version.

### Getting unstuck in an unfamiliar app

Drake is typing a report with a chart on screen. He says, “I can’t figure out how to get yesterday’s line on here too.” He keeps typing. One droid finds the chart control while another finds yesterday’s data. Both cursors show real progress at the same time. Drake’s pointer stays where he left it and every keystroke goes into his report.

As the first cursor points to the control, Aien says, “This is where you add another line. I’ll use yesterday’s run.” It adds the line and checks that the chart shows both runs. Drake can see how to repeat the task without having to perform any of the steps himself.

### Overnight kernel engineering

The first overnight assignment is to create custom Omega kernels. Aien identifies the computational problem and chooses the appropriate approach. The droids may work on GPU or CPU computation, operating system kernels, or new ways to run AI models.

Aien sets priorities across four goals based on where the work can have the greatest impact.

- Make voice, vision, cursor control and decisions feel faster in AienOS.
- Speed up model training and inference in Omega.
- Advance the standalone operating system and its hardware drivers.
- Explore new computing methods even when an immediate speedup is uncertain.

When Drake opens his MacBook in the morning, Aien remembers where they left off, tells him what the droids accomplished on Spark and resumes working alongside him. Drake speaks naturally and keeps using his own pointer while several droid cursors work in view.

### Live correction test

Drake keeps typing in the editor throughout this example.

| What Drake says or what arrives | Expected behavior |
| --- | --- |
| “Open the kernel benchmarks…” | A droid starts opening the results while Drake is still speaking. |
| “…and compare them with yesterday’s results…” | A second droid starts retrieving yesterday’s run. |
| “…actually, use last Tuesday’s results instead.” | The second droid switches to Tuesday. The first keeps the current benchmarks in view. |
| Yesterday’s results arrive late. | Aien keeps Tuesday as the comparison target. Yesterday’s figures stay out of the display, spoken answer and report. |

## In scope

### Where Aien runs

- **The native AienOS workspace is an infinite intelligent canvas.** Drake and the droids share one continuous space. Aien creates, arranges and connects documents, code, calculations, visualizations and interactive tools as needed. Each droid uses its own cursor on the canvas.
- **The first native workspace supports autonomous Omega engineering.** Drake and multiple droids can write, compile, run, visualize and improve Omega programs together.
- **Support both Mac apps under macOS and the standalone AienOS environment.** Physical startup on the M2 MacBook Air remains unverified.
- **Use OM-3 and OM-4 only.** Extend Omega where needed.
- **Aien runs continuously on Drake’s own hardware.** DGX Spark adds computing capacity and keeps the droids working while the MacBook sleeps. Personal data, models and decision making stay on hardware Drake owns.
- **The MacBook runs Aien autonomously without Spark.** Voice, live screen observation, local decisions and independent droid cursors keep working offline. Aien can start new objectives and run any engineering, testing or training task the MacBook can handle. It reconciles work with Spark when they reconnect.
- **Spark can adopt reversible improvements locally while disconnected.** It continues developing and testing changes independently. When the machines reconnect, Aien checks Spark’s discoveries and changes against Drake’s latest instructions and the work done on the MacBook.
- **One AienOS package handles voice, live screen observation and control.** Use a small icon on the Mac and let Drake speak without pressing a button.

### Voice and independent cursors

- **Aien helps Drake find things and use unfamiliar apps.** Drake can describe the result he wants in his own words. Aien uses what he sees on screen to identify the relevant app, object and controls and starts navigating in real time.
- **Aien demonstrates while doing the work.** When Drake is stuck, a droid shows the key step with its own cursor while Aien briefly explains it aloud. The droid finishes the task as Drake continues working.
- **Aien starts reversible actions while Drake is still speaking.** It anticipates his intent and adjusts as he speaks. When he corrects a target, droids redirect the affected steps, undo any mistaken changes and preserve work that still applies.
- **Drake always owns the physical pointer and keyboard focus.** Each droid uses its own cursor and input focus. If a step requires Drake’s pointer or focus, that step waits while independent work continues.
- **Droids work alongside Drake in the same window and document.** Drake sees each droid’s distinct ghost cursor and edits in real time while he keeps typing. Support for simultaneous edits still needs verification in each target Mac app.
- **Droids use a parallel workspace when a Mac app blocks simultaneous control.** Aien makes a working copy on the canvas, completes the task there and merges compatible changes back into the original when possible. Drake keeps working in the original with his own pointer and keyboard focus.
- **“Stop” immediately pauses the work Drake means.** Aien uses his pointer position, active window, recent conversation and current droid activity to identify what to pause. Unrelated work continues when the target is clear. If the target is unclear, Aien pauses all reachable droids. A disconnected Spark cannot receive the command until it reconnects.
- **“Undo that” reverses the mistake and repairs dependent work.** Aien preserves Drake’s edits and unrelated work, marks affected results invalid and automatically repeats the steps that relied on the mistake. For example, after undoing a droid’s kernel change, Aien reruns the affected benchmarks on Spark and updates the performance report with the new results.
- **Aien uses judgment when Drake edits an item a droid is changing.** It weighs the original instruction, the new edit and the surrounding work to infer Drake’s intent and act on it. It learns from his corrections. For example, a price Drake enters could be a final override or a new starting price for the droid’s adjustment.
- **Aien adapts how it shows results.** It chooses between navigating an existing app, showing an overlay or arranging a temporary workspace based on Drake’s request and current activity. Drake can keep typing in the same place throughout.

### Autonomous engineering

- **Aien takes initiative.** It learns Drake’s goals and keeps advancing them without waiting for him to name each task. It can spot opportunities, choose next steps and direct droids to carry them out.
- **Droids test competing changes in parallel.** When two approaches conflict, each droid develops and tests its own version while Drake keeps editing. Aien compares the results and automatically integrates the best verified change while preserving Drake’s work.
- **Aien switches between verified kernels in real time.** It keeps multiple versions when each works best under different conditions. It chooses based on Drake’s current activity, the hardware available and the objective. For example, it can favor quick voice and cursor responses during a conversation and switch to a kernel that finishes more training overnight.
- **Overnight work advances Drake’s objectives.** Aien identifies unfinished work, prioritizes projects, develops and tests solutions, and prepares the results for morning. It carries unfinished tasks into the next session and starts the briefing without being asked.
- **Independent experiments qualify each engineering improvement on its intended hardware.** Check correctness against a known result. Repeat the original and candidate benchmarks under comparable conditions, exercise realistic workloads, test for regressions and demonstrate rollback. A Spark result alone cannot qualify a MacBook kernel.
- **Aien adopts verified improvements automatically.** It keeps a working version it can restore. In the morning, Aien shows which workload and device each change helped, links the comparison to the test evidence and identifies any failures or missing checks.

### Decision models and memory

- **Aien learns to recognize intent from context.** It weighs Drake’s words and tone, what is on screen, his past behavior and his current goals. It can recognize a new objective even when Drake is thinking aloud without addressing Aien directly.
- **When intent is uncertain, Aien weighs the consequences.** It makes reversible decisions independently. It asks Drake before acting if a mistake would be difficult to undo.
- **Aien coordinates specialists with one voice, identity and shared memory.** Each specialist takes over only the decisions where it proves stronger. For example, a model that improves kernel design can direct that work while the existing specialist continues interpreting Drake’s speech.
- **The first decision system has two levels.** A fast specialist handles immediate voice and cursor decisions. A planning specialist solves unfamiliar problems, divides work among droids and revises the plan as results arrive. Both must work on the MacBook without Spark.
- **Build both decision models from scratch in Omega.** Design each architecture, initialize its weights and train it in OM-3 and OM-4 on Drake’s hardware. Neither specialist inherits pretrained weights, learns from another model’s answers or delegates decisions to the bundled language model.
- **New specialists earn control in stages.** First they pass controlled tests. Then they predict actions during live work without acting. Aien compares their predictions with the current specialist’s decisions using Drake’s actions, corrections and observed outcomes. A stronger candidate gradually takes on live tasks in its specialty. If performance slips, Aien automatically restores the previous specialist.
- **Train Aien’s decision models continuously on Drake’s hardware.** Learn from his workflow, conversations, screen activity, demonstrations, choices, corrections and the results of actions. Updated models must pass verification before taking control.
- **Aien preserves meaningful experiences in detail and summarizes routine activity.** It continuously observes speech, screen activity and interactions on Drake’s hardware. It keeps enough detail to revisit important moments, such as the correction that changed a kernel design. Routine activity becomes searchable knowledge. A summary may explain what happened even when the original audio or screen recording is unavailable.
- **Learn the principle behind a correction.** Aien infers why Drake intervened, identifies other situations where the same reasoning applies and shares the lesson with the relevant droids. A single correction can inform work across projects.

## Existing system and design choices

The installed Mac executable matches the hash in the [AienOS 0.6.0 build 7 checks](Canvas-20261216/Engineering/Checks/Readme.md). Those recorded tests used controlled windows and generated speech. The [startup report](Canvas-20261216/Engineering/Hardware/Boot%20readiness.md) covers virtual firmware runs. A physical boot on the M2 MacBook Air remains unverified.

The [OM-3 canvas](Canvas-20261216/Engineering/Sources/Guest/twing.om3) already draws individual droids from per-actor state. The [Mac host](Canvas-20261216/Engineering/Sources/Host/twinmac.om3) checks that the target app is in the background in `ax_background` and `ax_valid`. Its [documented controls](Canvas-20261216/Using%20AienOS.md) cover limited TextEdit and Preview actions. The existing command that moves the physical pointer conflicts with Drake’s exclusive ownership and must be retired from droid control.

### Proposed test for working in the same document

Drake keeps typing while a droid changes a chart. The canvas tracks each actor’s selection separately. For an outside Mac app, the host would first check whether it can address the chart directly while preserving Drake’s pointer, selection and keyboard focus. Verify the chart change and check that every keystroke reached the intended paragraph. If the app cannot do that, the direct edit waits and independent work continues.

For the parallel workspace test, keep the original chart as it was when the droid started. Compare that version with both the droid’s draft and the latest document. If Drake changes the title while the droid adds a data series, the merged chart must contain both changes. If they edit the same series in incompatible ways, keep both versions until Aien can resolve the conflict. If the host cannot read or safely apply an edit, show the draft as pending and leave the original intact.

### How the two specialists work together

The current [command interpreter](Canvas-20261216/Engineering/Sources/Modules/sroute.om3part) gives short literal commands priority. The [droid workers](Canvas-20261216/Engineering/Sources/Modules/dbrain.om3part) generate text in separate contexts. The canvas controls which results take effect.

The [voice tests](Canvas-20261216/Engineering/Skydive%20and%20AienOS.md) describe partial captions, but only completed utterances can currently trigger commands. The [existing package](Canvas-20261216/Engineering/Checks/Same%20image.md) includes Qwen and local speech weights. The decision models must work with Qwen disabled. The [speech recognizer and personalized voice](Canvas-20261216/Personal/Voice%20evaluation.md) handle audio input and output within AienOS. The from-scratch requirement applies to the two decision models.

| Event | Fast specialist | Planning specialist |
| --- | --- | --- |
| “Compare this with yesterday…” | Identify the chart under discussion and point to it. | Assign one droid to retrieve the prior run and another to check that both runs used comparable inputs. |
| “…actually, last Tuesday.” | Redirect the lookup immediately. | Revise the comparison and preserve any checks that still apply. |
| Yesterday’s result arrives late. | Keep the current cursor target. | Use Tuesday’s run for the report. |

For this test, we propose giving each revision of a request a distinct number. Before a result changes the chart or enters a spoken reply, the canvas checks that it still matches the active request and target. This lets a correction take effect even if the planner is still processing the previous request.

### Proposed first training experiment

Use repeatable tasks on the engineering canvas to generate examples with known outcomes. Vary the spoken phrasing, chart positions, available runs and order in which droids finish. Include cases where Drake changes his mind or is only thinking aloud. Save some entire tasks and phrasings for evaluation so training cannot reuse them.

| Specialist | What to learn | What to measure |
| --- | --- | --- |
| Fast | Choose the target and whether to point, begin a reversible step, wait, redirect or stop. | Time to the first correct action, wrong targets, false starts and actions after a stop. |
| Planner | Divide a goal into jobs, track dependencies and revise only the affected jobs. | Correct final result, unnecessary repeated work and preservation of Drake’s edits. |

Record the initial seed, model definition, training examples, compiler identity and checkpoint hashes for each run. Compare both specialists against the current command path on unseen cases. Test with Spark disconnected and Qwen unavailable. Reject any run that takes Drake’s pointer or keyboard focus or publishes a superseded result. Passing this experiment qualifies a model for silent observation only.

## Open questions

No product choices remain open from this interview. Three questions require experiments.

- Which Mac app versions can accept a real concurrent edit without disturbing Drake? M3 tests each action separately and keeps the parallel workspace available.
- Can both original specialists meet the response and memory budgets on the 8 GB MacBook? M6 and M7 test that with Spark disconnected. If results fall short, reduce context, resident weights or concurrency and rerun the same cases.
- Can the J413 sustain an independent engineering session with its physical devices? H0–H7 and M11 track this separately from the Mac app and virtual results.
