#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
echo "==> Running Python unit tests..."
PYTHONPATH="$ROOT_DIR/linux" python3 -m unittest discover -s "$ROOT_DIR/linux/tests" -v

echo "==> Running Android Kotlin unit tests..."
export JAVA_HOME="${JAVA_HOME:-$HOME/.local/jdk}"
export ANDROID_HOME="${ANDROID_HOME:-$HOME/Android/Sdk}"
cd "$ROOT_DIR/android"
./gradlew testDebugUnitTest --no-daemon

echo "==> All tests passed!"
