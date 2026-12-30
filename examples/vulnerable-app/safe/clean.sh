#!/bin/bash
# Safe Shell fixture — must produce 0 findings
if [[ "$STATUS" == "ok" ]]; then
  rm -rf "${WORK_DIR:?}"
fi
