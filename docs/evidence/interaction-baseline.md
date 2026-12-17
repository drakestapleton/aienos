# Interaction baseline on Apple Silicon

The behavioral reference is UllrAI/OpenSkydive at e096a84c475273270d88aed2d0961c78e3f04e21.
The baseline uses AienOS source from 746d011a8bcaf05930f22cf3cc14fba787579f34.
No upstream Swift, artwork or model service is linked.

Run `make -j2 test-interaction-baseline` in a fresh build directory. The target
uses a disposable fixture directory and reads a local v3 EFI file. Keep all
private data under the ignored build directory. The v3 adapter accepts the
278064920-byte Q4 variant and packs its header for the EL2 readiness test.
No inference quality or microphone claim follows from readiness.

## Verification on 17 December 2026

The pinned Omega MCP at 8d7912dacb7a5fc61184d3e7f699053a7ceedd60 compiled
both portable tools with compiler df7fc6588cb997b19993179271e9563af0fbc75ca4e87d600138fd0c57a0e26b.
The Mac compiler was 31e72871859828e19493d7395b9c70ff52e6f318bf1a8739863536d1897e2a72.
The NG units came from omega-mv f5a2f96e8c092fcc1264fe2714d3c7c5c8810a6c.
Aegis was c24477cd63e26b3f0833824fc8dad44ec28871810463aa1d238ee24dae062326.

The stock front end stopped at the host's v_drain call. Emitting with the
stock Mach-O backend then trapped with exit 103 at the missing atomic ABI.
The candidate uses the AienOS front end and optimizer, a host-only Mach-O
extension for callbacks, acquire/release, Q4 dot and redirect rejection,
and the unchanged freestanding emitter. The extension reuses the AienOS
Q4 emitter. Nested library calls on callbacks use the caller's thread stack.
Worker stack exhaustion, Q4 arithmetic and redirect handling need separate
stress and behavioral checks before interactive distribution.

Aegis cold lowering and strict Inspector covered 866 host functions in seven
slices and 1236 guest functions in ten slices. Each repeats the declarations.
The checker compared the lowered slices byte for byte, then the complete
assembly was compared and compiled as a unit. Altered bodies, changed
headers, wrong order and truncation were rejected on both targets.
Inspector's edge analysis is local to each slice. MCP rejects the host NG
target (25) and the guest and assembled host compiler exceed its input limit.
These targets were built and run using native NG. No whole-program formal
proof is claimed.

One run of the target exited 0. Elapsed seconds and maximum resident bytes
below are observations from /usr/bin/time -l around each timed process.
They include startup and are unsuitable for estimating cursor or stop latency.

| Fixture | Seconds | Resident bytes | Result |
| --- | ---: | ---: | --- |
| Host port | 0.98 | 26968064 | Generation, privacy and shutdown passed |
| Host actions | 1.02 | 83705856 | Invalid requests rejected |
| Host flow | 0.21 | 102809600 | Session and routing passed |
| Host icon | 0.18 | 84672512 | Privacy and visibility passed |
| QEMU EL2 | 7.85 | 440434688 | Full serial log matched historical M2 |

Eight isolation and four virtual board cases passed. The guest reached its
event loop with four droid contexts, speech resources, dirname and the
32-case Darwin stream check. Changing the resource header or payload
independently produced exit 46. A truncated EFI header returned 85.
The atomic lowering retry suite passed. No physical boot was attempted.
The installed application and previous saves were left in place.

## Local output identities

    358a99a8deff3fce10d35c626f5b552bcb18f7c2de1ea256f8b1c2206fb71fab  build/ng_aien3
    592a5600e42d80347d7ed428285a48c6fb491539d9ba331e429ec7413155a7d2  build/ng_host
    64d5da7cbf874dc113b53219f481abfbc204d4c6d538c2b4892382db77115b40  build/host.raw
    d711509e874c18ff1707ed67d6c4cfca4db1dec698235097d29cd164ea339fc0  build/guest.raw
    89ce2a7530580e76bec6bcb6dd65473ae99c0be71053103511e6e15320972fbb  build/check_parts
    409c95a47364a8afd35c0c31720cc57597bd9e757636bc1ab776513086b89795  build/boot_resources
