#!/bin/sh
printf 'Content-Type: application/octet-stream\r\n\r\n'
/bin/cat /opt/cortex-detection-image/fixtures/inert-webshell.txt
