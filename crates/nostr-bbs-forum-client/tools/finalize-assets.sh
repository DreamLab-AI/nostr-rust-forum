#!/usr/bin/env bash
set -euo pipefail
bash tools/public-url-links.sh
stage=${TRUNK_STAGING_DIR:?}
for file in "$stage"/*.wasm; do
    [[ -f $file ]] || continue
    if command -v wasm-opt >/dev/null; then
        wasm-opt -Oz --enable-bulk-memory --enable-mutable-globals \
            --enable-nontrapping-float-to-int --enable-sign-ext \
            --enable-reference-types --output "$file" "$file"
    else
        echo 'wasm-opt unavailable, skipping optimization' >&2
    fi
    name=${file##*/}
    # Trunk formats the 64-bit fingerprint without leading zeroes.
    [[ $name =~ ^nostr-bbs-forum-client-[0-9a-f]{1,16}_bg\.wasm$ ]] || continue
    # Trunk computed preload SRI before wasm-opt changed the bytes.
    digest=$(openssl dgst -sha384 -binary "$file" | openssl base64 -A)
    sed -E -i.bak "s|(href=\"[^\"]*$name\"[^>]*integrity=\")sha384-[^\"]+|\1sha384-$digest|" "$stage/index.html"
    rm "$stage/index.html.bak"
    grep -Fq "integrity=\"sha384-$digest\"" "$stage/index.html"
    sed -i.bak "s/__FORUM_WASM__/$name/g" "$stage/sw.js"
    rm "$stage/sw.js.bak"
done
