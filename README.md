> **RETIRED:** This repository is retired and preserved read-only as historical archive. Active pure-Omega code has moved to **omega-mv** ([Interplane](https://interplane.io/drakestapleton/omega-mv) | [GitHub](https://github.com/drakestapleton/omega-mv)), specifically `aienux/aienos/` (with active Aienux kernel work at [aienux](https://interplane.io/drakestapleton/aienux)).

# AienOS

AienOS is an operating environment and freestanding ARMv8-A EL2 hypervisor written in Pure Seeded Omega (`.om` with `om3` / `om2` headers). Instead of building on top of Unix, C, or Python scaffolding, AienOS compiles its own freestanding EL2 supervisor, Stage-2 memory isolation tables, Darwin Mach-O compatibility layer, and virtual Mac board tools directly through `OM3_AEGIS`, `omega-inspector`, and the seeded Omega NG compiler.

> **Archived historical snapshot (Milestones 1-5 of 5 landed; active Pure-Omega AienOS ships in `omega-mv` `aienux/aienos/`):** Consolidated Pure-Omega AienOS repository passing `19/19` `OM3_AEGIS` (`COLD_PROVED`) + `omega-inspector scan --strict` (`CLEAN`), `12/12` QEMU ARM64 EL2 tests (`8/8` Stage-2 isolation + `4/4` converged virtual Mac board with zero macOS host APIs), full `el2kernel01` boot with LLM + Whisper Q8 + Kokoro Q8 + Darwin Mach-O compatibility (`exit=0`, plus 1-bit tamper rejections `exit=46`), and live Apple XNU entry (`0x7602c480` -> `0x76978000`, `XNU handoffs 1`) on `macboard.raw` after resolving `mBoot` `iBoot Panic: 1205`. Full macOS userspace/GFX bring-up and physical Apple Silicon J413 bare-metal boot remain explicitly `BLOCKED_HARDWARE` / future work.

## AienOS Voice for Mac

![The floating AienOS bar with a text field, microphone, stop and menu](docs/voice/bar.png)

Use the offline Mac preview from the app you are working in. Type **open Calculator**,
then **point to seven**. With the marker visible, **click it** activates the key and
checks the display. The square stops work and mutes listening.

With the [local resources and build tools](docs/AIENOS-VOICE.md#build-and-run) available, run

```sh
make -j2 voice-app
open -g "build/AienOS Voice.app"
```

See the [voice and control guide](docs/AIENOS-VOICE.md), [motion preview](docs/voice/motion.gif)
and [verification record](docs/evidence/interaction-voice.md). The separate Guidance Trial
is a development fixture.

## What Is Verified Today

| Component | Scope Label | Evidence | What Remains Open |
| :--- | :--- | :--- | :--- |
| Freestanding EL2 supervisor, linker, `AIENRES1` & virtual Mac board (`src/el2/`) | `QEMU_EL2_PASS` | `8/8` Stage-2 isolation tests + full `el2kernel01` (LLM, Whisper Q8, Kokoro Q8, personal voice, Darwin Mach-O `dirname` + 32-case stream filter, 1-bit tamper rejection) + `4/4` converged virtual Mac board tests (`VMAppleCfg` RO, PL011, RTC/CTRR, `vmapple-blk` DMA, pause/resume, PSCI, `pvpanic`, bad-DMA rejection). | Physical J413 hardware window (Milestone 5 readiness gate). |
| Virtual Mac board & live XNU handoff (`src/macboard/macboard.om`) | `HOST_HVF_XNU_ENTRY_PASS` | Resolved `iBoot Panic: 1205` (`VMAppleCfg` SysCfg + `avp-rtc`/`avp-ctrr`/`pl031`/`pl061` + `EC=0x18` sysreg trap); `mBoot` hands off to XNU (`0x7602c480`, `boot_args` rev=3/ver=2, `XNU handoffs 1`) and executes past `ACTLR_EL1` into `0x76978000`; `AIEN_NO_SYSCFG=1` negative control reproduces pre-fix reset (`0x84000009`, `XNU handoffs 0`). | Converge virtual board devices under freestanding EL2 (Milestone 4); full macOS userspace/display bring-up is future work. |
| IM4P / LZFSE / DeviceTree / KernelCollection (`src/macboard/`) | `HOST_ORACLE_PASS` | `decode` matches `vma2macosap` (60,824 B) and `j413ap` (315,444 B) byte for byte and rejects `bad-0.im4p` (`rc=70`); `devtree` matches `vma2macosap`; `kcindex` matches `otool` (219 vma2 / 353 mac14g entries) and rejects swapped profiles (`rc=80`). | Complete. |
| OM-3 static & region verification | `OM3_AEGIS_PASS` | `19/19` standalone OM-3 modules pass `OM3_AEGIS` (`COLD_PROVED`) and `omega-inspector scan --strict` (`CLEAN`, `rc=0`). | The separate interaction baseline checks host and guest in slices. Cross-slice call graph analysis remains open. |
| Physical MacBook J413 bare-metal boot | `BLOCKED_HARDWARE` | Not attempted in this repository. | Requires explicit physical hardware window after Milestones 2-5. |

## Repository Layout

* `src/el2/` — Freestanding ARMv8-A EL2 monitor (`supervisor.om`), Stage-2/vector linker (`el2link.om`), and EL1 test guest (`el1client.om`).
* `src/macboard/` — Apple Virtual Mac board bring-up (`macboard.om`), kernel collection indexer (`kcindex.om`), LZFSE/IM4P decoders (`decode.om`, `envelope.om`, `lfcopy.om`, `literal.om`), Apple DeviceTree reader (`devtree.om`), virtual storage/vCPU/restore utilities (`storage.om`, `vcpu.om`, `vmfiles.om`, `vmrestore.om`, `macpilot.om`, `turns.om`).
* `src/darwin/` — ARM64 Mach-O Darwin compatibility interpreter (`darwin.om`) and stream filter fixture (`stream.om`).
* `src/guest/`, `src/host/` — Full AienOS guest kernel and macOS host wrapper sources.
* `compiler/ng_aien3.om` — Pure-Omega NG compiler source with the `@ng a64 aien3` freestanding PE32+ backend.
* `entitlements/hypervisor.plist` — macOS `com.apple.security.hypervisor` entitlement for signing `macboard.raw`.
* `docs/` — Engineering master plan ([MASTER-PLAN.md](docs/MASTER-PLAN.md)), interaction design ([INTERACTION-AND-LEARNING.md](docs/INTERACTION-AND-LEARNING.md)), platform verification checklist ([PLATFORM-AND-VERIFICATION.md](docs/PLATFORM-AND-VERIFICATION.md)), and committed receipts ([docs/evidence/](docs/evidence/)).

Private local VM disk images (`MacDisk.img`), Apple restore images (`*.im4p`), app bundles, and model/voice weights are strictly excluded via `.gitignore` and remain on local hardware only.

## Reproducible Build & Verification

Requires Apple Silicon macOS with pinned `~/.local/bin/omc`, `omega-inspector`, `qemu-system-aarch64`, and `spark` (`~/.local/bin/om3_aegis`) for OM-3 lowering:

```sh
make compilers         # builds build/ng_aien3 and build/ng_macos from Pure-Omega source
make verify-aegis      # runs OM3_AEGIS (COLD_PROVED) + omega-inspector scan --strict (CLEAN) on 19 units
make build             # compiles el2link, respack, supervisor/el1client/guest units, macboard, and CLI verifiers
make test-el2          # runs all 8 QEMU ARM64 EL2 positive & negative Stage-2 isolation controls
make test-el2-macboard # runs all 4 QEMU ARM64 EL2 converged virtual Mac board positive & negative controls
shasum -a 256 -c docs/evidence/SHA256SUMS.txt
```

## License & Trademarks

Licensed under `Apache-2.0 WITH LLVM-exception` (see [LICENSE](LICENSE)) with trademark reservations in [NOTICE](NOTICE).

## Interaction baseline

Run `make -j2 test-interaction-baseline` on an Apple Silicon Mac with a GUI session,
the pinned tools, Spark Aegis and the local v3 EFI resource image. Set
`LOCAL_EFI` to override the default installed app resource. This test boots
the newly built guest under QEMU. The local image supplies graphics and model
data only. Keep the private build directory on the local machine. No installation
or permission changes are required. See [coverage and limits](docs/evidence/interaction-baseline.md).

## Archived ARGUS-1 Containment Workspace (Superseded by `omega-mv`)

This repository also carries the unified `ARGUS-1` containment history (commit `603c91d`, PRs `#164` through `#172`) merged without rewriting either branch root:

* `crates/` and `Cargo.toml` - Rust workspace crates and containment codec/core tests.
* `native/argus/` and `native/capability/` - AEGIS containment gate and native fixtures.
* `ROADMAP.md` and `docs/PLAN_AUTHORITY.md` - ARGUS-1 planning and lane status docs.

GitHub and GitLab `main` fast-forward cleanly from `603c91d` onto this unified merge.
