#!/bin/sh
#
# Print a backtrace for each core file left behind by a crashed test
# program, for use in CI.  Core files must be named core.PROGRAM.PID,
# in the test directory, i.e. using a kernel.core_pattern sysctl of
# "core.%e.%p".  Prints nothing if there are no core files.
#
# Usage: test/ci-backtrace.sh

cd "`dirname $0`" || exit 1

# Fetch debug symbols for system libraries, if the distribution has a
# debuginfod server configured; normally only set in login shells.
if test -z "$DEBUGINFOD_URLS"; then
    DEBUGINFOD_URLS=`cat /etc/debuginfod/*.urls 2>/dev/null | tr '\n' ' '`
    export DEBUGINFOD_URLS
fi

for core in core.*.*; do
    test -f "$core" || continue

    prog=${core#core.}
    prog=${prog%.*}

    echo "==== Backtrace for ${prog} (${core}):"
    gdb -batch -iex 'set auto-load local-gdbinit off' \
        -iex 'set debuginfod enabled on' \
        -ex 'thread apply all bt full' "./${prog}" "$core" 2>&1
done
