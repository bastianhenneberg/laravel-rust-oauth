#!/usr/bin/env bash
# The package writes American English: a British spelling in its code, its English docs or its pages is a slip. The
# changelog keeps its published entries as they were, so it isn't read.
set -euo pipefail

root=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
british='\b\w*(recognis|organis|authoris|normalis|serialis|initialis|colour|behaviour|favour|neighbour|licence|centre|catalogue)\w*|\b(cancell|labell)(ed|ing)\b'

if git -C "$root" grep -n -i -E "$british" -- src tests README.md Cargo.toml resources/js \
    ':!resources/js/tests/i18n.test.ts' ':!resources/js/**/i18n.test.ts'; then
    echo "British spelling above; write it the American way." >&2
    exit 1
fi
