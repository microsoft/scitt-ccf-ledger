#!/bin/bash
# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

set -ex

CCF_VERSION=${CCF_VERSION:-"7.0.31"}
# SHA-256 of the ccf_devel_*_x86_64.rpm asset of the ccf-<CCF_VERSION> release,
# as GitHub lists it; set it too whenever CCF_VERSION changes or is overridden.
CCF_RPM_SHA256=${CCF_RPM_SHA256:-"a11189dacf85d34b0209ec16b72e96d87264072ee04db3e394e8f68ae709e0fb"}

# Runs a command up to 3 times, because package servers fail transiently (for
# example with HTTP 429 from packages.microsoft.com).
retry() {
    local attempt status
    for attempt in 1 2 3; do
        if "$@"; then
            return 0
        else
            status=$?
        fi
        if [ "${attempt}" -lt 3 ]; then
            echo "'$*' failed (attempt ${attempt} of 3), retrying in $((attempt * 60)) s" >&2
            sleep $((attempt * 60))
        fi
    done
    return "${status}"
}

retry tdnf install -y \
    git \
    build-essential \
    python3-pip \
    ca-certificates \
    jq \
    which \
    procps \
    clang-tools-extra-devel

# Download the CCF development package
CCF_RPM="ccf_devel_${CCF_VERSION//-/_}_x86_64.rpm"
curl -L "https://github.com/microsoft/CCF/releases/download/ccf-${CCF_VERSION}/${CCF_RPM}" -o ccf.rpm

# sha256sum exits non-zero (aborting via 'set -e') on mismatch.
echo "${CCF_RPM_SHA256}  ccf.rpm" | sha256sum -c -

retry tdnf install -y ./ccf.rpm
rm -f ccf.rpm

# If GITHUB_WORKSPACE is set, add it to the git safe directory list
# Otherwise, add all directories
if [ -n "$GITHUB_WORKSPACE" ]; then
    git config --global --add safe.directory "$GITHUB_WORKSPACE"
else
    git config --global --add safe.directory "*"
fi