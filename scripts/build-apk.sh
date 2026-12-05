#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export JAVA_HOME="${JAVA_HOME:-$HOME/.local/jdk}"
export ANDROID_HOME="${ANDROID_HOME:-$HOME/Android/Sdk}"
export PATH="$JAVA_HOME/bin:$ANDROID_HOME/platform-tools:$PATH"

cd "$ROOT_DIR/android"
echo "==> Running Android Kotlin unit tests (cross-platform crypto vectors)..."
./gradlew testDebugUnitTest --no-daemon

echo "==> Building ProximityKey debug APK..."
./gradlew assembleDebug --no-daemon

APK="$ROOT_DIR/android/app/build/outputs/apk/debug/app-debug.apk"
echo "==> Built APK: $APK"
ls -lh "$APK"
