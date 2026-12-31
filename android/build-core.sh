#!/usr/bin/env sh
set -eu
cd "$(dirname "$0")/.."
cargo ndk -t arm64-v8a -o android/app/src/main/jniLibs build -p thread-bell-bridge --release
