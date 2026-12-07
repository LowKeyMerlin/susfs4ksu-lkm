#!/system/bin/sh
MODDIR=${0%/*}
# Remove only this module's text redirects, leaving unrelated rules intact.
if [ -f "$MODDIR/policy_text.sh" ]; then
  /system/bin/sh "$MODDIR/policy_text.sh" disable || echo "policy-text cleanup failed; reboot removes runtime rules" >&2
fi
HOOK=/data/adb/post-fs-data.d/00-susfs-guard-lkm.sh
if [ -f "$HOOK" ] && cmp -s "$HOOK" "$MODDIR/early-dispatch.sh"; then
  rm -f "$HOOK"
fi
