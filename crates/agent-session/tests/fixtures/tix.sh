#!/bin/sh
set -eu
test "$TIXOLOGY_ORIGIN" = https://example.test
test "$TIXOLOGY_PROJECT" = project
test -S "$TIXOLOGY_SESSION_SOCKET"
test -f "$TIXOLOGY_TURN_BINDING"
test ${#TIXOLOGY_SESSION_CAPABILITY} = 64
printf '%s\n' "$1" >> tix-checks
case "$1:${2-}" in
    session:check) test ! -f deny-session ;;
    pubkey:) /bin/cat signer ;;
    secrets:claim-readiness)
        test "$#" = 7
        test "$3" = ticket
        test "$4" = --generation
        expected=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        if test -f generation; then expected=$(/bin/cat generation); fi
        test "$5" = "$expected"
        test "$6" = --revision
        test "$7" = 5
        /bin/cat readiness ;;

    request:GET)
        case "$3" in
            /tasks/ticket/claim-enrollment\?grant=fixture-grant\&generation=*\&claim_id=*) /bin/cat enrollment ;;
            /tasks/ticket/status) /bin/cat status ;;
            /tasks/ticket/execution-brief) /bin/cat brief ;;
            *) exit 1 ;;
        esac ;;
    *) exit 1 ;;
esac
