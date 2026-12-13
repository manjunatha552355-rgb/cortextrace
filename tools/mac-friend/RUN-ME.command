#!/bin/bash
# CortexTrace macOS test kit. Double-click this file. It asks nothing, needs no admin password, and puts everything
# it creates inside one folder: ~/Library/Application Support/CortexTraceMacTest (plus the report zip on the Desktop).
# Safe to run again and again. Written for the stock macOS bash 3.2 (no newer bash features).
#
# Optional environment (used by CI, not needed by people):
#   CT_REPORT_DIR   where to write the zip (default: ~/Desktop)
#   CT_WORK_DIR     working folder (default: ~/Library/Application Support/CortexTraceMacTest)
#   CT_REPO_DIR     use this source folder instead of the one this kit sits in or a download
#   CT_REF          git branch or tag to download when there is no local source (default: main)
#   CT_REFRESH=1    download the source again even if a copy exists
#   CT_STRICT=1     exit with an error code if any step failed (CI); people always get exit 0
#   CT_SCALE=1      multiply every time limit (use 2 on a slow Mac)

export LC_ALL=en_US.UTF-8 2>/dev/null
export NO_COLOR=1 npm_config_fund=false npm_config_audit=false npm_config_update_notifier=false
export CSC_IDENTITY_AUTO_DISCOVERY=false

KIT_DIR="$(cd "$(dirname "$0")" && pwd)"
STAMP="$(date +%Y-%m-%d)"
START_EPOCH="$(date +%s)"
WORK="${CT_WORK_DIR:-$HOME/Library/Application Support/CortexTraceMacTest}"
OUTDIR="${CT_REPORT_DIR:-$HOME/Desktop}"
ZIP="$OUTDIR/cortextrace-mac-report-$STAMP.zip"
RES="$WORK/results"
LOGS="$RES/logs"
SCALE="${CT_SCALE:-1}"
DEADLINE=$((START_EPOCH + 3 * 3600 * SCALE))   # whole run is capped at 3 hours
ZIP_DONE=0
FAILS=0
TOTAL=11
N=0

say() { printf '%s\n' "$*"; }
step() { N=$((N + 1)); say ""; say "[$N/$TOTAL] $*"; }

mkdir -p "$WORK" "$OUTDIR" || { say "Cannot create $WORK or $OUTDIR"; exit 0; }
rm -rf "$RES"; mkdir -p "$LOGS" "$RES/screenshots-source" "$RES/screenshots-app"
MARK="$WORK/.start-marker"; : > "$MARK"
export WORK RES KIT_DIR
SUMMARY="$RES/SUMMARY.txt"
: > "$SUMMARY"

# Keep the Mac awake while we work (built into macOS; stops by itself when this script ends).
command -v caffeinate >/dev/null 2>&1 && { caffeinate -dimsu -w $$ >/dev/null 2>&1 & }

# Run a command with a time limit and a log. perl ships with macOS; its alarm kills the whole process group.
# usage: boxed SECONDS LOGFILE command args...   returns the command's exit code (124 = timed out)
boxed() {
  local secs=$(( $1 * SCALE )) log="$2"; shift 2
  local now left; now="$(date +%s)"; left=$((DEADLINE - now))
  if [ "$left" -le 0 ]; then echo "skipped: overall time limit reached" > "$log"; return 125; fi
  [ "$secs" -gt "$left" ] && secs=$left
  local rc fns; fns="$(declare -f get_node get_source build_app prep_app 2>/dev/null)"
  # shellcheck disable=SC2016  # expanded by the inner bash on purpose
  local run_in_bash='eval "$FNS"; "$@"'
  export FNS="$fns"
  if command -v perl >/dev/null 2>&1; then
    {
      perl -e 'setpgrp(0,0); $SIG{ALRM}=sub{ kill "KILL", -$$; }; alarm shift; my $p=fork(); if(!$p){ exec @ARGV or exit 127 } waitpid($p,0); my $s=$?; exit(($s & 127) ? 128 + ($s & 127) : $s >> 8)' \
        "$secs" bash -c "$run_in_bash" _ "$@" > "$log" 2>&1 < /dev/null
      rc=$?
    } 2>/dev/null
  else
    bash -c "$run_in_bash" _ "$@" > "$log" 2>&1 < /dev/null; rc=$?
  fi
  [ "$rc" -eq 137 ] && rc=124
  return $rc
}

# usage: run "Short name" SECONDS logname command args...   (records PASS / FAIL / TIMEOUT / SKIPPED in SUMMARY)
run() {
  local name="$1" secs="$2" lg="$LOGS/$3.log"; shift 3
  boxed "$secs" "$lg" "$@"; local rc=$?
  case $rc in
    0) say "      ok"; echo "PASS     $name" >> "$SUMMARY" ;;
    124) say "      stopped: took too long (see the report)"; echo "TIMEOUT  $name" >> "$SUMMARY"; FAILS=$((FAILS + 1)) ;;
    125) say "      skipped"; echo "SKIPPED  $name" >> "$SUMMARY"; FAILS=$((FAILS + 1)) ;;
    *) say "      did not pass (exit $rc; the report has the details)"; echo "FAIL     $name (exit $rc)" >> "$SUMMARY"; FAILS=$((FAILS + 1)) ;;
  esac
  return $rc
}
note() { echo "$1" >> "$SUMMARY"; }

# Remove your home folder name from text before it goes into the report.
scrub() { sed -e "s#$HOME#~#g" -e "s#/Users/[^/ ]*#/Users/USER#g"; }

finish() {
  [ "$ZIP_DONE" = 1 ] && return; ZIP_DONE=1
  trap - EXIT INT TERM HUP
  say ""; say "Packing the report ..."
  {
    echo "CortexTrace mac report $STAMP"
    echo "duration_seconds: $(( $(date +%s) - START_EPOCH ))"
    echo "failed_steps: $FAILS"
  } > "$RES/HEADER.txt"
  # scrub personal paths from every text log
  for f in "$LOGS"/*.log "$RES"/*.txt; do [ -f "$f" ] && { scrub < "$f" > "$f.tmp" && mv "$f.tmp" "$f"; }; done
  rm -f "$ZIP"
  ( cd "$WORK" && ditto -c -k --keepParent results "$ZIP" ) >/dev/null 2>&1 || ( cd "$WORK" && zip -qr "$ZIP" results )
  if [ -f "$ZIP" ]; then
    say ""
    if [ "$FAILS" -eq 0 ]; then say "Everything passed."; else say "$FAILS step(s) did not pass. That is fine: the report explains why."; fi
    say "Report: $ZIP"
    say "Done — send this file back"
  else
    say "Could not make the zip. Please send the folder: $RES"
  fi
  [ "${CT_STRICT:-0}" = 1 ] && [ "$FAILS" -gt 0 ] && exit 1
  exit 0
}
trap finish EXIT
trap 'say "Stopped early."; finish' INT TERM HUP

say "CortexTrace Mac test. Please leave this window open and the Mac awake."
say "It can take 30 to 90 minutes. Windows may open and close by themselves: that is normal."
say "Nothing outside this folder is changed: $WORK"

# ---------------------------------------------------------------- 1. system info
step "Looking at this Mac"
{
  echo "date: $(date)"; echo "macOS: $(sw_vers -productVersion 2>/dev/null) ($(sw_vers -buildVersion 2>/dev/null))"
  echo "machine: $(uname -m)  cores: $(sysctl -n hw.ncpu 2>/dev/null)  ram_gb: $(( $(sysctl -n hw.memsize 2>/dev/null || echo 0) / 1073741824 ))"
  echo "rosetta_shell: $(sysctl -n sysctl.proc_translated 2>/dev/null)"
  echo "free_disk: $(df -h "$WORK" | tail -1)"
  echo "vscode: $(ls -d /Applications/Visual\ Studio\ Code.app 2>/dev/null || echo not-found)"
  echo "antigravity: $(ls -d /Applications/Antigravity.app 2>/dev/null || echo not-found)"
} > "$RES/system.txt" 2>&1
HW_ARM="$(sysctl -n hw.optional.arm64 2>/dev/null)"
if [ "$HW_ARM" = "1" ]; then ARCH=arm64; NODE_ARCH=arm64; else ARCH=x64; NODE_ARCH=x64; fi
echo "target arch: $ARCH" >> "$RES/system.txt"
export ARCH NODE_ARCH CT_REF
FREE_MB="$(df -m "$WORK" | tail -1 | awk '{print $4}')"
if [ "${FREE_MB:-0}" -lt 6000 ]; then say "      Only ${FREE_MB} MB free. About 6000 MB is needed. Please free some space and run again."; note "FAIL     disk space (${FREE_MB} MB free)"; FAILS=$((FAILS + 1)); exit 0; fi
note "PASS     system info"

# ---------------------------------------------------------------- 2. Node 24 (private copy, no admin password)
step "Getting Node.js (a private copy, no password needed)"
node_ok() { command -v node >/dev/null 2>&1 && [ "$(node -p 'process.versions.node.split(".")[0]' 2>/dev/null)" -ge 24 ] 2>/dev/null; }
get_node() {
  local base="https://nodejs.org/dist/latest-v24.x"
  curl -fsSL --retry 3 "$base/SHASUMS256.txt" -o "$WORK/SHASUMS256.txt" || return 1
  local line file sum; line="$(grep "darwin-$NODE_ARCH.tar.gz" "$WORK/SHASUMS256.txt" | head -1)"
  [ -n "$line" ] || return 1
  sum="${line%% *}"; file="${line##* }"
  rm -rf "$WORK/node" "$WORK/node-dl"; mkdir -p "$WORK/node-dl"
  curl -fSL --retry 3 "$base/$file" -o "$WORK/node-dl/$file" || return 1
  [ "$(shasum -a 256 "$WORK/node-dl/$file" | awk '{print $1}')" = "$sum" ] || { echo "checksum mismatch for $file"; return 1; }
  mkdir -p "$WORK/node" && tar -xzf "$WORK/node-dl/$file" -C "$WORK/node" --strip-components 1 || return 1
  rm -rf "$WORK/node-dl"
}
if ! node_ok; then
  [ -x "$WORK/node/bin/node" ] && export PATH="$WORK/node/bin:$PATH"
fi
if node_ok; then
  say "      already have it: node $(node -v)"; note "PASS     node present ($(node -v))"
else
  run "download Node.js 24" 600 node-download get_node
  [ -x "$WORK/node/bin/node" ] && export PATH="$WORK/node/bin:$PATH"
fi
if ! node_ok; then say "      Node.js could not be set up (is the internet on?). Sending the report so we can see why."; exit 0; fi
{ echo "node: $(node -v)"; echo "npm: $(npm -v)"; echo "node path: $(command -v node)"; } >> "$RES/system.txt"

# ---------------------------------------------------------------- 3. source code
step "Getting the CortexTrace code"
REPO=""
if [ -n "${CT_REPO_DIR:-}" ]; then REPO="$CT_REPO_DIR"
elif grep -q '"name": "cortextrace"' "$KIT_DIR/../../package.json" 2>/dev/null; then REPO="$(cd "$KIT_DIR/../.." && pwd)"
else
  REPO="$WORK/source"
  get_source() {
    local zipf="$WORK/source.zip" tmp="$WORK/source-tmp"
    curl -fSL --retry 3 "https://codeload.github.com/manjunatha552355-rgb/cortextrace/zip/refs/heads/${CT_REF:-main}" -o "$zipf" || return 1
    rm -rf "$tmp" "$REPO"; mkdir -p "$tmp"; unzip -q "$zipf" -d "$tmp" || return 1
    mv "$tmp"/*/ "$REPO" && rm -rf "$tmp" "$zipf"
  }
  if [ ! -f "$REPO/package.json" ] || [ "${CT_REFRESH:-0}" = 1 ]; then run "download source" 600 source-download get_source
  else say "      using the copy from last time"; note "PASS     source present (reused)"; fi
fi
if [ ! -f "$REPO/package.json" ]; then say "      No code to test. Sending the report."; exit 0; fi
export REPO; cd "$REPO" || exit 0
{ echo "repo: $REPO"; echo "version: $(node -p 'require("./package.json").version' 2>/dev/null)"; [ -d .git ] && git --no-optional-locks log -1 --format='commit: %H' 2>/dev/null; } >> "$RES/system.txt"
say "      $(node -p 'require("./package.json").version' 2>/dev/null) in $REPO"

# ---------------------------------------------------------------- 4..: the real work
step "Installing the parts CortexTrace needs (npm ci)"
run "npm ci" 1500 npm-ci npm ci
CI_OK=$?

step "Checking the code for mistakes (typecheck)"
if [ $CI_OK -eq 0 ]; then run "typecheck" 600 typecheck npm run typecheck; else note "SKIPPED  typecheck (npm ci failed)"; FAILS=$((FAILS + 1)); fi

step "Running all the automatic tests (the long one)"
if [ $CI_OK -eq 0 ]; then run "npm test" 2400 npm-test npm test; else note "SKIPPED  npm test (npm ci failed)"; FAILS=$((FAILS + 1)); fi
[ -f "$LOGS/npm-test.log" ] && grep -E '^. (tests|pass|fail|cancelled|skipped) [0-9]' "$LOGS/npm-test.log" > "$RES/test-counts.txt" 2>/dev/null

step "Opening the app from source and clicking through every page (e2e)"
if [ $CI_OK -eq 0 ]; then
  run "app icons" 300 icons npx electron scripts/icons.cjs
  run "npm run e2e" 1500 e2e-source env E2E_OUT="$RES/screenshots-source" npm run e2e
else note "SKIPPED  e2e (npm ci failed)"; FAILS=$((FAILS + 1)); fi

step "Building the Mac app (not signed, no Apple account)"
APP=""
build_app() {
  rm -rf release
  npm run build || return 1
  npx electron-builder --mac dir "--$ARCH" --publish never \
    -c.mac.identity=null -c.mac.notarize=false -c.mac.hardenedRuntime=false -c.mac.gatekeeperAssess=false || return 1
}
if [ $CI_OK -eq 0 ]; then
  run "build unsigned .app" 1500 build-app build_app
  APP="$(find release -maxdepth 3 -name '*.app' -type d 2>/dev/null | head -1)"; export APP
else note "SKIPPED  build (npm ci failed)"; FAILS=$((FAILS + 1)); fi

step "Preparing the built app so this Mac will open it"
prep_app() {
  [ -n "$APP" ] && [ -d "$APP" ] || { echo "no .app was built"; return 1; }
  # Apple Silicon refuses binaries with a broken signature, so give the app a free local "ad hoc" signature.
  # This is not a developer signature and costs nothing. Only the app we just built is touched.
  codesign --force --deep --sign - "$APP" || return 1
  codesign --verify --deep --strict "$APP" || return 1
  xattr -dr com.apple.quarantine "$APP" 2>/dev/null
  { echo "app: $APP"; codesign -dv --verbose=2 "$APP" 2>&1; echo "--- Gatekeeper opinion (expected: rejected, because it is not notarised) ---"
    spctl --assess --type execute --verbose=2 "$APP" 2>&1; echo "--- architecture ---"
    lipo -archs "$APP/Contents/MacOS/"* 2>&1 | head -3; du -sh "$APP"; } > "$RES/app-info.txt" 2>&1
  return 0
}
if [ -n "$APP" ]; then run "ad-hoc sign and verify" 300 prep-app prep_app; else note "SKIPPED  prepare app (no .app)"; FAILS=$((FAILS + 1)); fi

step "Starting the built app and checking it works (smoke test)"
APP_BIN=""
[ -n "$APP" ] && APP_BIN="$(find "$REPO/$APP/Contents/MacOS" -maxdepth 1 -type f 2>/dev/null | head -1)"
if [ -n "$APP_BIN" ]; then
  run "built app smoke test" 900 smoke-app env E2E_APP="$APP_BIN" E2E_OUT="$RES/screenshots-app" node scripts/e2e.mjs
else note "SKIPPED  smoke test (no built app)"; FAILS=$((FAILS + 1)); fi

# Crash reports that mention Cortextrace or Electron only (never other apps).
CRASHDIR="$HOME/Library/Logs/DiagnosticReports"
[ -d "$CRASHDIR" ] && find "$CRASHDIR" -maxdepth 1 -type f \( -iname 'Cortextrace*' -o -iname 'Electron*' \) -newer "$MARK" 2>/dev/null | while read -r f; do cp "$f" "$LOGS/crash-$(basename "$f")" 2>/dev/null; done

step "Reading the results"
{ echo ""; echo "Where this fails by design on macOS (needs paid Apple entitlements, see tools/mac-friend/README-FOR-FRIEND.md):"
  echo "  Endpoint Security events, system extensions, network content filters: not available."
  echo "  Expected: the app still runs and uses ordinary user-level monitoring (ps, lsof, file watching)."; } >> "$SUMMARY"
say ""; cat "$SUMMARY"
finish
