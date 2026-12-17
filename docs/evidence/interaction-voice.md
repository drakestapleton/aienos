# AienOS Voice Mac preview, 17 December 2026

The signed arm64 accessory started muted and exposed a 408 by 54 point
nonactivating panel with one text field and four buttons. A separate signed
Omega executable exercised the same host adapter against Calculator,
TextEdit and Preview. These are development checks on one Mac. Owner
microphone and simultaneous human input qualification remain open.

## Reproduce

Use the [Mac prerequisites](../AIENOS-VOICE.md#build-and-run) and the
[baseline EFI resource](interaction-baseline.md). The following targets
ran from an export of the Git index with an empty build directory.
The running check additionally requires a single expanded, running Voice
accessory and already authorized Accessibility for the test process.

```sh
make -j2 test-voice-lineage test-voice-running test-interaction-baseline test-guidance
shasum -a 256 -c docs/evidence/SHA256SUMS.txt
```

The voice, replay and proof work is also available via `make -j2 test-voice`.
The optional real app checks in `tests/voice/desktop.om` are separate from that
target. Never run the write cases on a personal document or a Calculator
session in use. The checks use disposable documents under `build/desk`.
Only the generated bar and motion preview are checked in.

## Observations

| Exercise | Result and limits |
| --- | --- |
| AppKit field | The field accepted text through its editor, submitted one action and released key status. The foreground application stayed the same. Opening an app is an intentional foreground change. |
| Icon motion | The native image export contained 120 frames at 40 ms each. The hover test checked lift, then reset displacement and lighting with motion paused. The still listening symbol uses fixed meter heights. Light, dark and increased contrast samples were inspected. |
| Calculator | A unique Seven received a click through its Accessibility action. The display changed to 7, then returned to 0 after a reviewed clear. In a separate run the sequence for 12 + 3 verified the transitions and 15 against the Omega calculation before clearing. Calculator was already running. |
| TextEdit | A moved caret refused Apply, preserved an inert draft and left unrelated input alone. A stopped request could not commit. The next approved insertion matched the expected text and range. A reviewed undo restored the original text. |
| Preview | Zoom in and out changed the observed page dimensions. Forward and reverse scrolling moved the scrollbar in the expected direction. This checks direction, without certifying an exact page number. |
| Four droids | Four independent click-through panels resolved distinct controls. Redirecting the third and stopping the fourth preserved two request IDs. An unnumbered follow-up retained the fourth droid's target and was cancelled before dispatch. A revised TextEdit proposal survived another droid's activity. |
| Voice boundaries | Partial input could only point. Room speech without the required address could not press a control. A stale transcription after Stop could not create work. Delayed simulated consent after Stop and private mode could not start listening. Guide only prevented a write. |
| Local inference | A question about France returned Paris. A second job was cancelled while another droid pointed. A selection summary returned generic language and left the source intact. Replacing yesterday with last Tuesday rejected the earlier simulated result and preserved a different job ID. This tests revision handling, without a historical data source. |
| Guest | The shared parser selected a corrected native card and accepted an individual stop. Non-point Mac requests were rejected by the pointing path. Four native markers, an independent edit, selection and human pointer assertions passed. QEMU reached the event loop and delivered a frame. All eight EL2 and four virtual board cases passed. Two corrupted resource images were rejected. |

### Speech and timing

With Calculator open, `AIEN_AUDIO_TARGET=1 build/desktop.raw` exercised
Kokoro, in-memory audio conversion, Whisper, the final transcript handler and
the live Accessibility resolver in guide-only mode. No physical microphone,
speaker playback or key press was used. The three English development
utterances produced the following raw strings. All three recovered the intended
operations. Exact transcription failed on all three.

| Spoken fixture | Whisper output | Observed routing |
| --- | --- | --- |
| Droid one, point to seven. | Droid 1.7. | D1 marked Seven |
| Droid three, point to seven. Actually, point to nine. | Droid 3.7, actually 0.9. | D3 marked Nine |
| Stop droid two. | Stop drawing too. | D2 retired while D3 remained bound |

The numeric shorthand is voice-only and only yields pointing. The alternate
address in the last example is accepted only for stop. No inference result
gets execution authority. The samples were used during development. They give
no estimate of accuracy on unseen requests.

`AIEN_VOICE_TIMING=1 build/desktop.raw` used the Mac monotonic clock with
integer millisecond resolution. After one warm-up, all 100 requests in the
last run reached marker placement and cleared the lane on Stop. The 95th
ordered placement time was 55 ms and the 99th ordered stop time was 2 ms.
An earlier run measured 42 ms and 1 ms. The fixture measures synchronous
request handling through marker geometry and accepted stop through dispatch
inhibition. It excludes microphone detection, ASR, physical input, final
window-server presentation and competing workloads. An earlier cold startup
probe took 1.39 seconds and used 94,994,432 resident bytes, including a
600 ms minimum wait. It preceded the final motion refinements.

### Failure cases

Scalar speech missed the original local time limit. A Q4 worker crashed
when given a quarter of its required group count. The repaired worker
matched scalar Omega on groups 4 through 140 in steps of four and rejected
an invalid count with exit 74. The native speech passes rejected malformed
and already-transformed inputs. The NG validator checked the original IR,
each pass and optimized IR before emission.

The initial larger guest fixture exceeded the loader bound and returned
116. Sharing the parser eliminated the redundant pointing grammar, keeping
the loader bound unchanged. A first parallel launch made the running-accessory
check see two copies and return 187. The check now waits for the probe when
requested together. Neither failure counts as a passing run.

## Source, proof and rollback

The Harness PIN uses omega-mv `f5a2f96e8c092fcc1264fe2714d3c7c5c8810a6c`.
The Mac checkout at `51c91f982ebc378e4b14a331d294b4808c33ce1a` had the same
`seed/ng` tree. The active preconfigured compiler had a different digest.
The qualified Omega MCP compiled the portable command cases, recovery,
both vector passes, NG validator and Immortal checker with the matching
compiler. The Linux desktop replay returned 0 with empty stdout and stderr.
The full NG sources exceeded the MCP limit of 524,288 bytes. They ran
through the native NG backends. Compiler SHA-256 values follow.

    df7fc6588cb997b19993179271e9563af0fbc75ca4e87d600138fd0c57a0e26b  Linux MCP compiler
    31e72871859828e19493d7395b9c70ff52e6f318bf1a8739863536d1897e2a72  Mac omc
    c24477cd63e26b3f0833824fc8dad44ec28871810463aa1d238ee24dae062326  OM3 Aegis
    a2bc244449fd22d66e9d87d41766e32a3c5f154a2ae1143ecd14350b12c9b53d  Omega Inspector

Cold Aegis lowering and strict Inspector covered 1,079 host and 1,259
guest functions in nine and ten slices respectively. The test assemblies
also passed. The checker reconstructed each unit byte for byte. Altered
bodies, headers, order and truncated slices failed. Strict scans passed for
the project vector emitters. Running Inspector separately on the external
NG sources concatenated with their declarations produced existing ordering
and analysis diagnostics. The coverage is per slice and per authored emitter.

The OM-4 capability and certificate digest binding passed. Native Evidentia
at `61ed15d6327b2b7d549f6ea6c8b55175175ea467` replayed the combined
admission and voice OMEV02 bytes independently with 11 declarations and
no axioms. The required root was
`f67d9924ffb782c82fd0c4499d2a1537333b83f9975a942d19ee08ffe82bd380`.
The weaker finality premise failed with 76, a substituted proof failed
binding with 72 and a corrupted header failed with 74. The projections
model the guards at `vd_reserve`, `ix_allowed` and `vd_result`. At-most-once
admission depends on the trusted monotone history and the earlier
[admission proof](interaction-control.md). The logic assumes authentic
state, order and observations. Source refinement, AX atomicity, input
ownership and model accuracy remain empirical obligations.

The [Immortal pin](voice.pin) verified all 13 entries, including both archived
parents, protected cases, checked assemblies, proof and executable digests.
The checker source came
from `f9a86aa09e94c07d081880ce596b25daeaf9d649`. The reference executable
is ad hoc signed for this toolchain. Replacing the replay case with the
restart case returned 3. A missing input to the hash command returned 2.
There is no trained model promotion. The original installation was
untouched. A signed copy of the preceding preview was retained locally
and compared before replacement. Quit the accessory to return to the
original installation. Resolve unknown effects in the target app before
starting more work. Opaque reservation IDs in defaults inhibit automatic
retry. They are not an authenticated document journal.

OpenSkydive `e096a84c475273270d88aed2d0961c78e3f04e21` informed the
behavior only. See NOTICE for adapted Omega Droids speech emitters.
The original Kokoro and Whisper emitter SHA-256 values were
`e0ba624e8e86511e994ea283f0adf19f55bdca1d6c1648d12a5e7e0ac390a0cf`
and `050d1c5b30f4d3ab648ecedf0ceffd471704134d4a4f57366cab85045301d924`.

## Remaining gates

The owner's live mic and typing trial, Notes, Numbers and Keynote edits,
chart undo, held-out performance and quality, saturation and interrupted
upgrades, fully concurrent guest editing, physical devices and Spark
continuity remain unqualified. The Mac preview uses local adapters.
It does not establish complete M0 through M7 acceptance.
