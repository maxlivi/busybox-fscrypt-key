#!/bin/sh
# Cross-check fskey against the BusyBox applet on a scratch ext4 image.
# Needs root, mkfs.ext4, a loop device and busybox with fscrypt_key.
#   sudo ./test.sh [path/to/fskey] [busybox]
set -u
F=$(realpath "${1:-./fskey}")
BB="${2:-busybox} fscrypt_key"
[ -x "$F" ] && [ ! -d "$F" ] || { echo "no fskey binary: $F"; exit 1; }
$BB status / >/dev/null 2>&1; [ $? -le 1 ] || { echo "no fscrypt_key in busybox"; exit 1; }
T=$(mktemp -d)
M=$T/mnt
fail=0
ok()  { echo "ok   $1"; }
bad() { echo "FAIL $1"; fail=1; }
check() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1 (got '$2', want '$3')"; fi; }

mkdir $M
truncate -s 64M $T/img && mkfs.ext4 -q -O encrypt $T/img && mount -o loop $T/img $M || exit 1
trap 'umount $M 2>/dev/null; rm -rf $T' EXIT

for i in 1 2 3 4 5; do
	mkdir $M/bb$i
	FSCRYPT_PASSPHRASE=pass$i $BB init $M/bb$i >/dev/null
	echo data$i > $M/bb$i/f
	$BB lock $M/bb$i >/dev/null
	check "busybox init $i, locked" "$($F status $M/bb$i)" locked
	FSCRYPT_PASSPHRASE=pass$i $F unlock $M/bb$i >/dev/null
	check "busybox init $i, fskey unlock" "$(cat $M/bb$i/f)" data$i
	$F lock $M/bb$i >/dev/null
done

mkdir $M/fk
FSCRYPT_PASSPHRASE=two $F init $M/fk >/dev/null
echo hello > $M/fk/f
$F lock $M/fk >/dev/null
[ -e $M/fk/f ] && bad "fskey lock hides names" || ok "fskey lock hides names"
FSCRYPT_PASSPHRASE=two $BB unlock $M/fk >/dev/null
check "fskey init, busybox unlock" "$(cat $M/fk/f)" hello
$BB lock $M/fk >/dev/null

FSCRYPT_PASSPHRASE=wrong $F unlock $M/fk 2>/dev/null && bad "wrong passphrase refused" || ok "wrong passphrase refused"
check "still locked" "$($F status $M/fk)" locked

FSCRYPT_PASSPHRASE=pass1 FSCRYPT_NEWPASS=three $F passwd $M/bb1 >/dev/null
check "fskey passwd keeps it locked" "$($F status $M/bb1)" locked
FSCRYPT_PASSPHRASE=pass1 $BB unlock $M/bb1 2>/dev/null && bad "old passphrase refused" || ok "old passphrase refused"
FSCRYPT_PASSPHRASE=three $BB unlock $M/bb1 >/dev/null
check "fskey passwd, busybox unlock" "$(cat $M/bb1/f)" data1

$BB lock $M/bb1 >/dev/null
FSCRYPT_PASSPHRASE=three FSCRYPT_NEWPASS=four $BB passwd $M/bb1 >/dev/null
echo four | $F unlock $M/bb1 >/dev/null
check "busybox passwd, fskey unlock (stdin)" "$(cat $M/bb1/f)" data1

exec 3<$M/bb1/f
$F lock $M/bb1 2>/dev/null && bad "lock with open file fails" || ok "lock with open file fails"
check "partially locked" "$($F status $M/bb1)" "partially locked (files in use)"
exec 3<&-
$F lock $M/bb1 >/dev/null
check "lock after close" "$($F status $M/bb1)" locked

$F status $M 2>/dev/null && bad "unencrypted dir refused" || ok "unencrypted dir refused"
FSCRYPT_PASSPHRASE= $F unlock $M/bb2 2>/dev/null && bad "empty passphrase refused" || ok "empty passphrase refused"
mkdir $M/full; touch $M/full/x
FSCRYPT_PASSPHRASE=x $F init $M/full 2>/dev/null && bad "non-empty dir refused" || ok "non-empty dir refused"
[ -e $M/full.fskey ] && bad "no key file left behind" || ok "no key file left behind"

[ $fail = 0 ] && echo "all tests passed" || echo "SOME TESTS FAILED"
exit $fail
