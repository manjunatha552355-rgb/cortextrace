# Testing CortexTrace on your Mac (no tech skills needed)

Thank you for helping. You do **not** need to install anything, type commands, or know any code. You do not need an Apple Developer account. It costs nothing. It takes about 30 to 90 minutes, mostly waiting.

You already have VS Code and Antigravity. Leave them as they are. Please **do not open them during the test** (the test starts a small pretend "AI agent" of its own and does not touch your real ones).

## What you need

- A Mac that is plugged in, with the internet on.
- About 6 GB of free space (it is all removed again if you delete one folder, see the end).
- You logged in and at the screen. Do not lock it. The kit keeps the Mac awake.

## Steps

**1. Open the folder you were sent.** Find the file called **RUN-ME.command** (a small black icon).

**2. Open it the first time with right-click.** macOS is careful with files that came from the internet.

- Hold **Control** and click the file (or right-click it).
- Choose **Open**.
- A box says "macOS cannot verify the developer". Click **Open** again.

(If you see only "Cancel" and "Move to Bin", and no Open button: open **System Settings > Privacy & Security**, scroll down, find the message about RUN-ME.command, and click **Open Anyway**, then try step 2 again.)

**3. A black window opens and starts working.** It prints short lines such as `[4/11] Installing the parts...`. It asks you nothing and never asks for your password. Just wait. Windows may flash open and shut by themselves; that is normal. Please do not click on them.

**4. Wait for the last line.** It says:

> Done — send this file back

and shows a file name like `cortextrace-mac-report-2026-12-05.zip`. That file is on your **Desktop**.

**5. Send that one zip file back** (email, WhatsApp, drive, anything). That is all.

If something goes wrong or says "did not pass", you still send the zip. That is the point of the test. Do not try to fix anything.

## If it will not open

- The file does not do anything when double-clicked: use the right-click way in step 2.
- It says "permission denied": open **Terminal** (press Cmd+Space, type Terminal, press Enter), type `bash ` (with a space after it), drag the **RUN-ME.command** file into the Terminal window, press Enter.
- You can run it again whenever you like. It is safe. It starts fresh and writes a new zip with today's date.

## What the kit does (so nothing is a surprise)

| Step | Plain words |
|---|---|
| 1 | Writes down your Mac model and macOS version |
| 2 | Downloads Node.js (a free tool) into its own folder. No installer, no password |
| 3 | Downloads the CortexTrace code from GitHub (or uses the folder it is in) |
| 4 to 6 | Installs the parts, checks the code, runs all the automatic tests |
| 7 | Opens CortexTrace from the code and clicks through every page, taking screenshots |
| 8 | Builds a Mac app. It is **not signed by Apple** (that costs money; see below) |
| 9 | Gives that app a free local stamp so your Mac will start it, and removes the "downloaded from the internet" mark from **that one app only** |
| 10 | Starts the built app and checks it works |
| 11 | Puts the logs, screenshots and results in one zip on your Desktop |

**Where things go:** everything it makes is inside `~/Library/Application Support/CortexTraceMacTest` (your Home folder, Library, Application Support, CortexTraceMacTest). The only other thing is the zip on your Desktop. It does not read your documents, photos, browser, passwords or VS Code / Antigravity settings. Your name is replaced with `USER` in the logs before zipping. The zip holds: logs, screenshots of the CortexTrace app, your Mac model and macOS version, and a list of whether VS Code and Antigravity are installed. Crash reports are included only if they are named Cortextrace or Electron. You can open the zip and look before sending.

**No password:** it never uses `sudo` and never asks for your password. If a box ever asks for your password, press Cancel and tell us; that would be a mistake in the kit.

**Time limits:** each step has a limit, and the whole thing stops after 3 hours at most. A slow Mac can run it with more time: open Terminal, type `CT_SCALE=2 bash ` then drag RUN-ME.command in, press Enter.

## How to open the built app yourself (optional)

The app it builds is in `~/Library/Application Support/CortexTraceMacTest/source/release/mac-arm64/Cortextrace.app` (or `mac/` on an older Intel Mac), or inside the folder you were sent under `release/`. Because it is not notarised by Apple:

1. **Control-click (right-click) the app, choose Open, then Open again.** Only needed the first time.
2. On newer macOS the first time may just refuse. Then go to **System Settings > Privacy & Security**, scroll down to "Cortextrace was blocked", and click **Open Anyway**.
3. Advanced: `xattr -dr com.apple.quarantine /path/to/Cortextrace.app` removes the "downloaded" mark. The kit does this itself, only for the app it built, so you normally do not need to.

## What cannot work on a Mac without paid Apple permissions

Some deep protections need Apple's **Endpoint Security** and **system extension** permissions. Apple gives those only to paid developer accounts, so this free build does not include them:

| Feature | On this free build |
|---|---|
| Deep process and file events from the kernel (Endpoint Security) | Not available. The app uses ordinary user-level checks instead (process list, network connections, file watching) |
| Blocking file or network actions at system level (system extension, network filter) | Not available. The app still warns and can hold actions that go through its own gate and agent hooks |
| Automatic start with a root service and the privileged sensor | Not available. The app shows "advanced protection unavailable" and keeps working |

Everything else is the same: dashboard, agent hooks, detection rules, alerts, audit log, consent screen, exports. The test checks that the app starts and behaves calmly when those pieces are missing (it must not crash).

## Cleaning up afterwards

Drag the folder `CortexTraceMacTest` (in Home > Library > Application Support) to the Bin, and the zip from the Desktop once sent. If you used the downloaded copy there is nothing else. Nothing was installed anywhere else.
