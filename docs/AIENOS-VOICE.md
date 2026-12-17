# AienOS Voice

![AienOS Voice with Talk or type, microphone, stop and menu](voice/bar.png)

The Mac preview opens a floating bar above your apps. Click **Talk or type**,
enter a request and press Return. The bar releases keyboard focus after submission.
You can keep working while the droids point. Their markers let your clicks through.
Opening an app explicitly brings it forward.

## First request

1. Type **open Calculator**. Wait for Calculator to open.
2. Type **Droid one, point to seven**. If prompted, use **•••** and
   **Allow computer control**. In macOS Accessibility settings choose
   **AienOS Voice**, return to Calculator and repeat the pointing request.
3. Say or type **Actually, point to nine**. With the new marker visible,
   **click it** asks the same droid to press that key. The reply reports the observed display.
4. Try **How did you do that?** for the last available explanation.

For one calculation, start with a clear display and ask **Open Calculator and
calculate twelve plus three**. AienOS checks each transition, including the
answer, before continuing. It stops if the display, window or foreground app
changes unexpectedly. The supported expression has two whole numbers up to
999, a positive first operand, one operation and a nonnegative whole result.
Use digits for numbers over twenty.

## Talk and redirect

- **Blue microphone** starts local listening. Click again to mute. For hands-free
  actions start with a droid name, for example **Droid three, zoom in**.
  Voice recognition runs in English. A misheard request can target a different
  control, so choose **Guide only** for a first pass.
- **•••** offers **Hold right Option to talk**. Hold for at least a quarter second,
  speak and release before 14 seconds. First use can require the macOS
  microphone prompt. After granting access, press and hold again.
- **Stop droid two** cancels that droid. **Stop** or the square mutes,
  cancels outstanding work and removes the markers. Already dispatched effects
  can still complete. Check the app if the result is uncertain.
- **•••** lets you silence replies, pause computer control, go private, or quit.
  **Go private** also clears pending conversations and sharing. Use **Leave private
  mode** to resume. The microphone starts off at each launch.

Partial speech can point. A completed request is required for an action.
Name droids one through four for independent requests. Correct an in-flight
request with **Actually, use last Tuesday**. The revision cancels the old
answer. The assistant only has the information you supply or share. It cannot
retrieve an earlier document from the date alone.

## Work in a document

| In your app | Try | What happens |
| --- | --- | --- |
| TextEdit | **Droid two, type Review the totals** | Place an empty caret first. Check the destination and exact text, then click **Apply** within 30 seconds. |
| TextEdit | **Droid two, undo that edit** | Review removal of the last verified insertion within two minutes. The document, text and caret must still match. |
| Selected text | **Summarize my selection** | A local model reads up to 512 selected characters from a supported control. Check its answer against the source. |
| Preview PDF | **Zoom in**, **zoom out**, **scroll down** | AienOS reads the page dimensions or scroll position back. |
| Other accessible windows | **Show me the search button** | A single visible match gets a marker. Multiple matches need clarification. |

For append or prepend, place the caret at the corresponding end of the document.
Use a plain text area of up to 65,536 UTF-16 units and an insertion of at most
360 units. If a caret or text conflict prevents Apply, **Recover draft** in
the menu puts the proposed text back in an empty command field for a new review.
It expires after two minutes. The menu also reopens pending reviews and replies
from other droids. Recovery never sends text to another app by itself.

Notes and the presentation and chart controls remain experimental. An unsupported
control may allow only a pointer or a refusal. **Guide only** turns supported
press requests into guidance and blocks other app changes. If AienOS cannot
verify an action it leaves an unresolved record for that droid. Inspect the
destination before choosing **I checked the app. Clear pending review**. This
clears the record without retrying the operation.

## Movement and privacy

Click the AienOS mark to collapse or expand the bar. The menu moves it between
the top and bottom of the screen. The [motion preview](voice/motion.gif) shows
the native controls with simulated pointer positions and audio levels. The
icons respond to hover and activity. **Pause icon motion** and macOS Reduce
Motion both keep a still view, including a fixed listening symbol.

Microphone, Accessibility and optional single-window sharing are separate.
Typing and local questions work without enabling the microphone. Accessible
controls can be found with sharing off. Sharing is optional for visual guidance.
Use **Stop sharing** when finished. The assistant uses local models and does
not require a network service. Opening an app can still start that app's own
network activity. No background action uses the system clipboard, synthetic
keystrokes or physical pointer movement.

## Build and run

Use Apple Silicon macOS, the [repository toolchain](../README.md#reproducible-build--verification)
and an existing local AienOS resource installation in
`~/Applications/AienOS.app/Contents/Resources`. The app reads its mark, fonts
and private Neural assets there. This repository excludes the models. The
build uses Spark for checked Omega lowering. The running bar works offline.

```sh
make -j2 voice-app
open -g "build/AienOS Voice.app"
```

Keep one copy running. For a local build, quit the old accessory before opening
a replacement. A new ad hoc signature may require reviewing the app in System
Settings. Quitting Voice leaves the original AienOS installation and standalone
guest in place.

See the [verification record](evidence/interaction-voice.md) for tested versions,
limits and the separate owner checks.
