#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Rebuild the patches from the stock ROM zip and compare with the hashes of the
# build that was tested on a real phone. Doesn't need a phone, except for stage 2's policy.
# usage: tests/known-good.sh lineage-24.0-20261013-UNOFFICIAL-a32.zip [policy-work-folder]
set -e
cd "$(dirname "$0")/.."
w=work-test; rm -rf $w
python3 a32fix.py extract "$1" $w
python3 a32fix.py build 1 $w
grep -q 9abe8316ceaf3a55b18c8fe2207a1fea83dc478e532969dc06633bfb334d47e0 $w/stage1/manifest.json && echo "stage 1 PASS"
if [ -n "$2" ]; then
    cp "$2"/policy.pol "$2"/policy.json $w/
    python3 a32fix.py build 2 $w
    grep -q 02c85706008e82bf93561408724ca73a0d09f81b9f708b8f50dcdf0579eb0743 $w/stage2/manifest.json
    grep -q 658485a9d9a86ebc41ec0daa59702c398a9da19c6c1a2928c90702b5dbfa1d60 $w/stage2/manifest.json && echo "stage 2 PASS"
fi
rm -rf $w
