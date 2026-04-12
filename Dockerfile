FROM python:3.12-slim-bookworm

LABEL maintainer="https://github.com/prowler-cloud/prowler"
LABEL org.opencontainers.image.source="https://github.com/prowler-cloud/prowler-iac-action"
LABEL org.opencontainers.image.description="Prowler Cloud IaC Security GitHub Action"

ARG TRIVY_VERSION=0.69.2
ARG PROWLER_VERSION=""

# Install system dependencies
# hadolint ignore=DL3008
RUN apt-get update && apt-get install -y --no-install-recommends \
    wget ca-certificates jq git \
    && rm -rf /var/lib/apt/lists/*

# Install Trivy
RUN ARCH=$(uname -m) && \
    if [ "$ARCH" = "x86_64" ]; then \
        TRIVY_ARCH="Linux-64bit" ; \
    elif [ "$ARCH" = "aarch64" ]; then \
        TRIVY_ARCH="Linux-ARM64" ; \
    else \
        echo "Unsupported architecture for Trivy: $ARCH" && exit 1 ; \
    fi && \
    wget --progress=dot:giga "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_${TRIVY_ARCH}.tar.gz" -O /tmp/trivy.tar.gz && \
    tar zxf /tmp/trivy.tar.gz -C /tmp && \
    mv /tmp/trivy /usr/local/bin/trivy && \
    chmod +x /usr/local/bin/trivy && \
    rm /tmp/trivy.tar.gz

# Install Prowler
# hadolint ignore=DL3013
RUN if [ -n "$PROWLER_VERSION" ]; then \
        pip install --no-cache-dir "prowler==${PROWLER_VERSION}" ; \
    else \
        pip install --no-cache-dir prowler ; \
    fi

# Create cache directories with proper permissions
RUN mkdir -p /tmp/.cache/trivy && chmod 777 /tmp/.cache/trivy

COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

ENTRYPOINT ["/entrypoint.sh"]
