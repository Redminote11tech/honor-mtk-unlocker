#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
GUI_DIR="$ROOT/gui"
DIST_DIR="$ROOT/dist-windows"
WRAP_DIR="$ROOT/gui/target/.win-cc-wrap"

mkdir -p "$WRAP_DIR"

if command -v x86_64-w64-mingw32-gcc >/dev/null 2>&1; then
  CC_BIN="x86_64-w64-mingw32-gcc"
  AR_BIN="x86_64-w64-mingw32-ar"
elif command -v zig >/dev/null 2>&1; then
  cat > "$WRAP_DIR/zig-win-cc" <<'EOF'
#!/usr/bin/env bash
args=()
for a in "$@"; do
  case "$a" in
    --target=*|-Wl,-Bdynamic|-Wl,-Bstatic|-nodefaultlibs) ;;
    -l:libpthread.a|-lmsvcrt|-lmingwex|-lmingw32|-lgcc) ;;
    -lgcc_eh) args+=("-lunwind") ;;
    *) args+=("$a") ;;
  esac
done
exec zig cc -target x86_64-windows-gnu "${args[@]}"
EOF
  cat > "$WRAP_DIR/zig-win-ar" <<'EOF'
#!/usr/bin/env bash
exec zig ar "$@"
EOF
  cat > "$WRAP_DIR/x86_64-w64-mingw32-dlltool" <<'EOF'
#!/usr/bin/env bash
exec zig dlltool "$@"
EOF
  chmod +x "$WRAP_DIR/zig-win-cc" "$WRAP_DIR/zig-win-ar" "$WRAP_DIR/x86_64-w64-mingw32-dlltool"
  export PATH="$WRAP_DIR:$PATH"
  CC_BIN="$WRAP_DIR/zig-win-cc"
  AR_BIN="$WRAP_DIR/zig-win-ar"
else
  echo "Error: install either 'mingw-w64-gcc' or 'zig' to cross-compile Windows .exe locally." >&2
  exit 1
fi

export CC_x86_64_pc_windows_gnu="$CC_BIN"
export AR_x86_64_pc_windows_gnu="$AR_BIN"
export CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER="$CC_BIN"

echo "==> Building Windows release binary (x86_64-pc-windows-gnu) using $CC_BIN..."
(cd "$GUI_DIR" && cargo build --release --target x86_64-pc-windows-gnu)

EXE="$GUI_DIR/target/x86_64-pc-windows-gnu/release/honor-mtk-unlocker.exe"
ls -lh "$EXE"

mkdir -p "$DIST_DIR/stage"
rm -rf "$DIST_DIR/stage"/*
cp -f "$EXE" "$DIST_DIR/stage/honor-mtk-unlocker.exe"
if [ -f "$ROOT/vendor/DFRoot.apk" ]; then
  cp -f "$ROOT/vendor/DFRoot.apk" "$DIST_DIR/stage/DFRoot.apk"
fi

# Bundle Google's Windows adb.exe + DLLs if not already cached
PT_CACHE="$ROOT/gui/target/platform-tools-win"
if [ ! -f "$PT_CACHE/adb.exe" ]; then
  echo "==> Downloading Google Windows platform-tools (adb.exe + DLLs)..."
  mkdir -p "$PT_CACHE"
  curl -fsSL "https://dl.google.com/android/repository/platform-tools-latest-windows.zip" -o "$PT_CACHE/pt.zip"
  unzip -qo "$PT_CACHE/pt.zip" "platform-tools/adb.exe" "platform-tools/AdbWinApi.dll" "platform-tools/AdbWinUsbApi.dll" -d "$PT_CACHE"
  mv -f "$PT_CACHE/platform-tools/"* "$PT_CACHE/"
  rm -rf "$PT_CACHE/platform-tools" "$PT_CACHE/pt.zip"
fi
cp -f "$PT_CACHE/adb.exe" "$PT_CACHE/AdbWinApi.dll" "$PT_CACHE/AdbWinUsbApi.dll" "$DIST_DIR/stage/"

rm -f "$DIST_DIR/honor-mtk-unlocker-windows.zip"
(cd "$DIST_DIR/stage" && zip -qr "$DIST_DIR/honor-mtk-unlocker-windows.zip" .)
rm -rf "$DIST_DIR/stage"
ls -lh "$DIST_DIR/honor-mtk-unlocker-windows.zip"
