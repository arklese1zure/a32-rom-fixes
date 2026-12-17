#!/system/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Runs ON THE PHONE (Android booted, root adb). Rebuilds the full policy from the
# ROM's own CIL files plus a32-fixes.cil. neverallow checks stay enabled.
# usage: compile.sh <fixes.cil> <output.pol>
set -e
S=/system/etc/selinux X=/system_ext/etc/selinux P=/product/etc/selinux V=/vendor/etc/selinux
v=$(cat $V/plat_sepolicy_vers.txt)
g=$(cat $V/genfs_labels_version.txt)
pv=$(getprop ro.build.version.sdk)
A=""
add() { if [ -s "$1" ]; then A="$A $1"; fi; }
for f in $S/mapping/$v.cil $X/system_ext_sepolicy.cil $X/mapping/$v.cil \
         $P/product_sepolicy.cil $P/mapping/$v.cil \
         $V/plat_pub_versioned.cil $V/vendor_sepolicy.cil /odm/etc/selinux/odm_sepolicy.cil; do add $f; done
for f in $S/plat_sepolicy_genfs_*.cil; do
    n=${f##*_genfs_}; n=${n%.cil}
    if [ "$n" -le "$g" ] 2>/dev/null; then add $f; fi
done
echo "vendor policy $v, genfs $g, sdk $pv"
secilc $S/plat_sepolicy.cil -m -M true -G -c 31 $A "$1" -o "$2" -f /dev/null
