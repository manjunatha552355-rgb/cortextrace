# 1. Get started

[Guide home](README.md) · Next: [2. Monitor agent activity](02-monitor.md)

This chapter takes you from download to your first monitored agent session in about ten minutes.

## System requirements

| | Minimum |
|---|---|
| Windows | Windows 10 or 11, x64 or Arm64. No administrator rights needed. |
| macOS | macOS 12 or later, Apple silicon or Intel. |
| Linux | A 64-bit distribution that runs AppImage, `.deb` or `.rpm` packages. The tray icon needs a StatusNotifier host (on GNOME, the *AppIndicator* extension). |
| Disk | About 400 MB for the app, plus space for your activity history (you set the retention period). |

## Step 1: Install

Download the installer for your system from the project's **Releases** page.

> **About the security warning.** This beta is not code-signed, so Windows and macOS warn you the first time. Each download comes with a checksum, a signature and a build attestation; the release notes show how to check them.

**Windows**
1. Run `Cortextrace-2.0.0-beta.1-win-x64.exe` (or `-win-arm64.exe` on Arm devices). It installs for your user only.
2. If SmartScreen shows *Windows protected your PC*, select **More info**, then **Run anyway**.
3. For managed deployment, use the `.msi`: `msiexec /i Cortextrace-2.0.0-beta.1-win-x64.msi /qn`.

**macOS**
1. Open the `.dmg` and drag CortexTrace to **Applications**, or run the `.pkg`.
2. On first open, macOS says the developer cannot be verified. Open **System Settings > Privacy & Security** and select **Open Anyway**.
3. Allow keychain access when asked; CortexTrace keeps its local keys there.
4. Allow notifications so approval requests reach you.

**Linux**

| Package | Install |
|---|---|
| AppImage | `chmod +x Cortextrace-*.AppImage && ./Cortextrace-*.AppImage` |
| Debian or Ubuntu | `sudo apt install ./Cortextrace-*-linux-amd64.deb` |
| Fedora or RHEL | `sudo dnf install ./Cortextrace-*-linux-x86_64.rpm` |

> **Upgrading from 0.1.x?** CortexTrace 2 upgrades your existing history on first start, and 0.1.x cannot read it afterwards. Close the old app and copy your data folder first: `%APPDATA%\Cortextrace` on Windows, `~/Library/Application Support/Cortextrace` on macOS, `~/.config/Cortextrace` on Linux.

## Step 2: Complete the first-run guide

![First-run guide listing every data source CortexTrace uses](images/onboarding.png)

The first-run guide appears once. It:

1. **Shows exactly what is monitored**: the process list, network connection metadata, workspace file changes and, only if you connect them, agent hooks and telemetry. File contents are never collected.
2. **Lists the agents it found** on this machine, from running processes and known configuration folders.
3. **Offers to connect each agent.** Connecting adds CortexTrace's hooks or telemetry settings to the agent's configuration. CortexTrace backs up the agent's configuration file before every change.
4. **Offers start at login**, so monitoring resumes whenever you sign in.
5. **Offers a safe self-test.** It creates a demonstration detection and a demonstration approval from synthetic events, so you can see an alert end to end without risking anything.

**Restart each agent you connected** so it picks up the new settings.

## Step 3: Check that monitoring works

1. Use one of your connected agents as normal, for example ask Claude Code to list the files in a project.
2. Open **Live feed**. Within a few seconds you see the agent's session start and its commands, file changes and tool calls arrive.
3. Open **Health check** (in **Manage**) to see the status of each collector and integration, with guidance for anything that needs attention.

## Where CortexTrace lives on your computer

- **Window and tray.** Closing the window keeps CortexTrace running in the system tray (menu bar on macOS), so monitoring continues. Use the tray icon to reopen the window or quit.
- **Start at login.** When on, CortexTrace starts hidden in the tray when you sign in. Change it in **Settings**. On Linux, set it up once as described in `docs/INSTALL.md`.
- **Pause monitoring.** The **Pause monitoring** button at the bottom of the sidebar stops collection until you select **Resume monitoring**.
- **Your data.** Everything is stored in a local database in your data folder. **Settings** shows its location and lets you set how long history is kept.

## Get around the app

![Agents page with the sidebar, role view selector and search](images/agents.png)

- **Sidebar.** Pages are grouped by what you are doing: *Monitor*, *Inventory*, *Activity*, *Control*, *Supply chain*, *Security*, *Integrations*, *Safety nets* and *Manage*.
- **View selector.** At the top of the sidebar, **View** switches between role views: **Admin** (everything), **Analyst** (investigate and respond), **Developer** (my device and my approvals), **Executive** (summaries and reports) and **Employee** (what is monitored and my alerts). A view only changes what is shown; permissions are still checked on every action.
- **Command palette.** **Ctrl K** (**⌘ K**) jumps to any page or action by name.
- **Time range.** Most pages have a **15m / 1h / 24h / 7d / 30d** selector at the top right.
- **Themes.** Light, dark and high-contrast themes follow your system setting, or choose one in **Settings**.
- **Keyboard.** Every screen works with the keyboard. Open **Show keyboard shortcuts** from the command palette for the full list.
