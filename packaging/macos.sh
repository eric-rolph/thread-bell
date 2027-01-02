#!/usr/bin/env sh
set -eu
cd "$(dirname "$0")/.."
cargo build --release
APP="dist/Thread Bell.app"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp target/release/thread-bell "$APP/Contents/MacOS/thread-bell"
cp assets/icon-256.png "$APP/Contents/Resources/icon.png"
cat > "$APP/Contents/Info.plist" << 'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleExecutable</key><string>thread-bell</string>
  <key>CFBundleIdentifier</key><string>io.github.eric-rolph.thread-bell</string>
  <key>CFBundleName</key><string>Thread Bell</string>
  <key>CFBundleVersion</key><string>2.2.2</string>
  <key>LSUIElement</key><true/>
</dict>
</plist>
EOF
echo "Built $APP"
