#!/bin/sh
# Build the reftrace extension in place (needs the CPython headers).
set -e
cd "$(dirname "$0")"
inc=$(python3 -c 'import sysconfig; print(sysconfig.get_paths()["include"])')
ext=$(python3 -c 'import sysconfig; print(sysconfig.get_config_var("EXT_SUFFIX"))')
cc -O2 -fPIC -shared -I"$inc" reftrace.c -o "reftrace$ext"
