#!/bin/sh
set -eu
printf 'Content-Type: text/plain\r\n\r\n'
printf '%s\n' 'cortex-detection-image-cgi'
/usr/bin/id
