#!/bin/sh

rm -f debug.log child.log

ulimit -c unlimited
ulimit -t 120

unset LANG
unset LC_MESSAGES

# Enable glibc heap consistency checks, and memory randomization.
MALLOC_CHECK_=2
MALLOC_PERTURB_=`expr $RANDOM % 255 2>/dev/null`
export MALLOC_CHECK_ MALLOC_PERTURB_

# neon.prio lives in the source directory, which differs from $PWD
# for a VPATH build.
export GNUTLS_SYSTEM_PRIORITY_FILE=${SRCDIR:-$PWD}/neon.prio

# Use the SoftHSM token created by makekeys, if any, for PKCS#11.
if test -f softhsm2.conf; then
    export SOFTHSM2_CONF=$PWD/softhsm2.conf
fi

# Likewise the OpenSSL configuration to use that token.
if test -f openssl-p11.conf; then
    export OPENSSL_CONF=$PWD/openssl-p11.conf
fi

export TEST_QUIET=${TEST_QUIET:-1}
KEEP_GOING=${KEEP_GOING:-0}

RETVAL=0

for f in $*; do
    if ${HARNESS} ./$f ${SRCDIR}; then
        :
    else
        RETVAL=$?
        echo ' -->>>' "$f failed => ${RETVAL}"
        [ $KEEP_GOING -eq 1 ] || break
    fi
done

exit $RETVAL
