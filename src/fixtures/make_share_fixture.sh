#!/bin/sh
# Rebuilds shared-writable.img.zst: a 109 MiB volume with a subvolume `vol`
# and its snapshot `snap`, both holding reflinked and zstd-compressed files
# (B4's crash cuts). Needs root, btrfs-progs and zstd; run in WSL:
#   wsl.exe -d kali-linux -u root -- sh make_share_fixture.sh <out dir>
set -e
here=$(cd "$(dirname "$0")" && pwd)
out=${1:-$here}
work=$(mktemp -d)
mkdir -p "$work/mnt"
modprobe btrfs 2>/dev/null || true
img="$work/s.img"
truncate -s 109m "$img"
mkfs.btrfs -q -f "$img"
mount -o loop "$img" "$work/mnt"
m="$work/mnt"
btrfs subvolume create "$m/vol" > /dev/null
mkdir "$m/vol/d" "$m/vol/z"
i=1
while [ $i -le 80 ]; do
    head -c $((3000 + i * 200)) /dev/urandom > "$m/vol/d/f$i"
    i=$((i + 1))
done
head -c 150000 /dev/urandom > "$m/vol/big"
cp --reflink=always "$m/vol/big" "$m/vol/big-twin"
mount -o remount,compress-force=zstd "$m"
i=1
while [ $i -le 12 ]; do
    yes "line $i of the compressed file" | head -c $((40000 * i)) > "$m/vol/z/c$i"
    i=$((i + 1))
done
mount -o remount,compress=no "$m"
echo hello > "$m/vol/d/tiny"
btrfs subvolume snapshot "$m/vol" "$m/snap" > /dev/null
sync
umount "$m"
btrfs check --readonly --check-data-csum "$img"
zstd -19 --long=27 -q -f "$img" -o "$out/shared-writable.img.zst"
[ -n "$KEEP" ] || rm -rf "$work"
ls -l "$out/shared-writable.img.zst"
