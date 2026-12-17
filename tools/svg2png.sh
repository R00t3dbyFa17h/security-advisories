#!/bin/sh
IN="$1"; OUT="$2"; W="$3"; H="$4"
/usr/bin/chromium --headless=new --no-sandbox --force-device-scale-factor=2 \
  --window-size="${W},${H}" --default-background-color=00000000 --hide-scrollbars \
  --screenshot="$OUT" "$IN" >/dev/null 2>&1
