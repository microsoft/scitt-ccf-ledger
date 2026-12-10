#!/bin/bash
# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

# Checks request logging across three-node networks, for internally forwarded
# and redirected requests, which single-node functional tests cannot exercise.
# Uses the SCITT build installed under SCITT_DIR (see build.sh) and CCF's test
# infrastructure from CCF_DIR, reusing run_functional_tests.sh's virtual
# environment when present.

set -ex

SCITT_DIR=${SCITT_DIR:-/tmp/scitt}
CCF_DIR=${CCF_DIR:-/opt/ccf}
WORKSPACE=${WORKSPACE:-/tmp/scitt-request-logging-network}

if [ ! -f "venv/bin/activate" ]; then
    python3.12 -m venv venv
    source venv/bin/activate
    pip install --disable-pip-version-check -q -e ./pyscitt
    pip install --disable-pip-version-check -q -r test/requirements.txt
else
    source venv/bin/activate
fi

for mode in forwarding redirect; do
    PYTHONPATH="$CCF_DIR/bin" python -m test.request_logging_network "--$mode" \
        --binary-dir "$CCF_DIR/bin" \
        --package "$SCITT_DIR/bin/cchost" \
        --workspace "$WORKSPACE" \
        --label "request_logging_$mode" \
        --worker-threads 2
done
