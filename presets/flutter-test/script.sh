#!/bin/bash
# Runs the Flutter test suite; a failing test fails the hook (exit code
# propagated by set -e).
set -euo pipefail

flutter test
