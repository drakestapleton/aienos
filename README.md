# AienOS

AienOS is an operating environment and freestanding ARMv8-A EL2 hypervisor written in Pure Seeded Omega (`.om` with `om3` / `om2` headers). Instead of building on top of Unix, C, or Python scaffolding, AienOS compiles its own freestanding EL2 supervisor, Stage-2 memory isolation tables, Darwin Mach-O compatibility layer, and virtual Mac board tools directly through `OM3_AEGIS`, `omega-inspector`, and the seeded Omega NG compiler.

> **Current status (research-grade, Milestone 2 of 5 landed):** The freestanding EL2 hypervisor boots and enforces Stage-2 isolation in QEMU ARM64 (`8/8` isolation controls pass), AND boots the full AienOS kernel (`el2kernel01`) with all local LLM, speech recognition, personal voice, and Darwin Mach-O compatibility fixtures verified across the EL2 `AIENRES1` boundary (`exit=0`, plus 3/3 tamper/baseline negative controls). Resolving Apple’s pre-XNU `PSCI_SYSTEM_RESET` (`0x84000009`) in `macboard`, converging virtual Mac board services under freestanding EL2, and physical Apple Silicon J413 bare-metal boot remain open.

## What Is Verified Today

| Component | Scope Label | Evidence | What Remains Open |
| :--- | :--- | :--- | :--- |
| Freestanding EL2 supervisor, linker & `AIENRES1` (`src/el2/`) | `QEMU_EL2_PASS` | `8/8` isolation tests (`noel2=114`, `el2tty=0`, `protect-L=0`, `protect-W/C/X=45`, `protect-O/U=46`) + full `el2kernel01` boot with LLM, Whisper Q8, Kokoro Q8, personal voice, and Darwin Mach-O `dirname` + 32-case stream filter verified (`exit=0`), plus 1-bit payload/header tamper rejection (`exit=46`). | Converge virtual Mac board services onto freestanding EL2 (Milestone 4). |
| IM4P / LZFSE / DeviceTree / KernelCollection (`src/macboard/`) | `HOST_ORACLE_PASS` | `decode` matches `vma2macosap` (60,824 B) and `j413ap` (315,444 B) byte for byte and rejects `bad-0.im4p` (`rc=70`); `devtree` matches `vma2macosap`; `kcindex` matches `otool` (219 vma2 / 353 mac14g entries) and rejects swapped profiles (`rc=80`). | Diagnose and resolve `PSCI_SYSTEM_RESET` (`0x84000009`) between XNU unpack and entry handoff in `macboard` (Milestone 3). |
| OM-3 static & region verification | `OM3_AEGIS_PASS` | `19/19` standalone OM-3 modules pass `OM3_AEGIS` (`COLD_PROVED`) and `omega-inspector scan --strict` (`CLEAN`, `rc=0`). | Split-unit `OM3_AEGIS` automation for `src/guest/guest.om` and `src/host/host.om` (> 256 KiB). |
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
make compilers      # builds build/ng_aien3 and build/ng_macos from Pure-Omega source
make verify-aegis   # runs OM3_AEGIS (COLD_PROVED) + omega-inspector scan --strict (CLEAN)
make build          # compiles el2link, supervisor.raw, el1client.raw, macboard.raw, and CLI tools
make test-el2       # runs all 8 QEMU ARM64 EL2 positive & negative isolation controls
shasum -a 256 -c docs/evidence/SHA256SUMS.txt
```

## License & Trademarks

Licensed under `Apache-2.0 WITH LLVM-exception` (see [LICENSE](LICENSE)) with trademark reservations in [NOTICE](NOTICE).
