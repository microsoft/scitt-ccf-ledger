ARG CCF_VERSION="7.0.32"
# SHA-256 of the ccf_devel_*_x86_64.rpm asset of the ccf-<CCF_VERSION> release,
# as GitHub lists it; set it too whenever CCF_VERSION changes or is overridden.
ARG CCF_RPM_SHA256="21c66e83849b5e09f24aef1c88f4551f63130cee3c843215ddc16e62cd4f553e"

FROM mcr.microsoft.com/azurelinux/base/core:3.0

ARG CCF_VERSION
ARG CCF_RPM_SHA256

RUN tdnf update -y && \
    tdnf install -y \
    git \
    gh \
    build-essential \
    python3-pip \
    ca-certificates \
    jq \
    which \
    procps \
    docker-cli \
    docker-buildx \
    clang-tools-extra-devel && \
    \
    # Download the CCF development package
    CCF_RPM="ccf_devel_${CCF_VERSION//-/_}_x86_64.rpm" && \
    curl -L "https://github.com/microsoft/CCF/releases/download/ccf-${CCF_VERSION}/${CCF_RPM}" -o ccf.rpm && \
    \
    # Verify against CCF_RPM_SHA256; fails on mismatch.
    echo "${CCF_RPM_SHA256}  ccf.rpm" | sha256sum -c - && \
    \
    tdnf install -y ./ccf.rpm && \
    rm ./ccf.rpm && \
    \
    git config --global --add safe.directory /workspaces/scitt-ccf-ledger
