# Four-marker interaction trial

Status is **pending owner trial**. Parent 776d9ae includes the admission
library. This candidate compiles it with both targets and uses the common
visibility check for object, revision, epoch, uniqueness and sensitivity.
External writes are outside this milestone.

Run `make -j3 guidance-trial test-guidance test-control test-parts` on the
baseline toolchain. Launch the resulting AienOS Guidance Trial.app from
the build directory for the separate live check. The trial has its own
entry point and does not start the normal assistant or change permissions.

1. Keep both windows visible. Confirm four numbered rings appear in the
   first window. If the windows obscure each other, reopen on the main display.
2. Click the first field, type uppercase AB and drag across both letters.
3. Click the second field and type uppercase CD. The trial ends after
   two minutes or when it verifies the result. It stores no input.
4. Record the dialog and any missing marker, focus change, missed input
   or pointer displacement. Any interference fails the trial even if the
   dialog reports success.

## Scripted results on 17 December 2026

The combined target exited 0. The signed bundle passed strict code signature
verification and the direct AppKit field and selection test. The separate
host fixture verified four non-key click-through panels, re-targeted the
third from a typed request, and checked retirement and privacy. These tests
use local window geometry and synthetic label positions. They do not test
a foreign app or capture a user's screen. Each Mac marker is scoped to
the same currently shared window. A changed observation invalidates marks.

The freestanding guest test exercised four independent targets, corrected
a simulated partial transcript while editing, invalidated an unrelated
stale target and preserved the text AB, selection, caret and human pointer.
It verified scoped stop and privacy before the event loop. The production
guest still matched the baseline QEMU serial oracle. Both corrupted resource
images were rejected. Physical typing, microphone, broad app compatibility,
latency percentiles, model evaluation and physical boot remain untested.

The pinned MCP compiled the portable replays. The two host NG inputs gave
target error 25 and both guest inputs exceeded the MCP input limit. Native
NG compilation, Aegis reassembly checks and per-slice strict Inspector ran on
the actual units. The original host privacy diff passed a dry-run application
against this source and remains separate in its owner's checkout.

## Candidate SHA-256 identities

    91111861b8fdacc6e82afe4ab849b474e65a909c6dc48186c21335b0164740d1  build/host.raw
    9a26c786029ac5e898498f2db4e6ad5c3cc62003213cecbdf2c502b80efe9962  build/trial.raw
    5787df7970173e4e05ea2f518c8b9dce57df7cc0026849d6aad76c589f601036  build/guest.raw
    83555fee87322770871c36f57dd8e4919ce237dc580a4130119f4c6203bc0349  build/guidance.raw
    212685f79b04d784fee546b3df9bce1a769243249e84fc17bff67688691dd5f1  build/assembled/host.om
    3281d8790137f932fc0165b90eca27c7de066a4f0078878ffbc357561db3ef5f  build/assembled/trial.om
    d79d7a114915c3c2d3c5377936942294f418abe5a9b02aec66b798679442c70e  build/assembled/guest.om
    f9b0ce91943b216d8f7fc4af1941a0d0c4a2eb90d26bd79bd64f7477a5836b50  build/assembled/guidance.om
    707b6f2b7c74ce8dcd622795c5b3b900a4f28e8fe88628a40ec0d1ed15770d01  build/AienOS Guidance Trial.app/Contents/MacOS/Guidance
