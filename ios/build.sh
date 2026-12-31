#!/usr/bin/env sh
set -eu
cd "$(dirname "$0")/.."
cargo build -p thread-bell-bridge --release --target aarch64-apple-ios
cd ios
xcodegen generate
xcodebuild -project ThreadBell.xcodeproj -scheme ThreadBell -configuration Release -destination 'generic/platform=iOS' build
