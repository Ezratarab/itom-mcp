# OpenShift-ready image: UBI 9 + Python 3.12, non-root, works with the
# "restricted-v2" SCC (random UID, GID 0) and a read-only root filesystem.
#
# Build arguments (all optional):
#   BASE_IMAGE     base image; point it at your internal mirror on-prem, e.g.
#                  --build-arg BASE_IMAGE=registry.corp.local/ubi9/python-312:latest
#                  For reproducible builds pin it by digest (...python-312@sha256:<digest>).
#   OFFLINE=1      install Python packages only from ./wheelhouse (no network at all).
#                  Fill wheelhouse/ first with: python scripts/download_wheels.py
#   PIP_INDEX_URL  use an internal PyPI mirror (Artifactory/Nexus) instead of pypi.org.
ARG BASE_IMAGE=registry.access.redhat.com/ubi9/python-312:latest

# ---------- build stage: build the wheel ----------
FROM ${BASE_IMAGE} AS build
ARG OFFLINE=0
ARG PIP_INDEX_URL=https://pypi.org/simple
USER 1001
WORKDIR /opt/app-root/src
COPY --chown=1001:0 pyproject.toml README.md ./
COPY --chown=1001:0 src ./src
COPY --chown=1001:0 wheelhouse ./wheelhouse
RUN if [ "$OFFLINE" = "1" ]; then \
      pip install --no-cache-dir --no-index --find-links wheelhouse hatchling \
      && pip wheel --no-cache-dir --no-index --no-deps --no-build-isolation --wheel-dir /tmp/dist . ; \
    else \
      pip install --no-cache-dir build \
      && python -m build --wheel --outdir /tmp/dist ; \
    fi

# ---------- runtime stage ----------
FROM ${BASE_IMAGE}
ARG OFFLINE=0
ARG PIP_INDEX_URL=https://pypi.org/simple
LABEL name="itom-mcp" \
      summary="ServiceNow ITOM MCP server" \
      io.openshift.expose-services="8080:http"

USER 1001
# Dependencies are installed ONLY from the hash-pinned lockfile (supply-chain protection),
# also in OFFLINE mode: every wheel from wheelhouse/ must match a hash in requirements.lock.
# The app wheel itself is installed without resolving dependencies.
COPY --chown=1001:0 requirements.lock /tmp/requirements.lock
COPY --chown=1001:0 wheelhouse /tmp/wheelhouse
COPY --from=build /tmp/dist/*.whl /tmp/
RUN if [ "$OFFLINE" = "1" ]; then PIP_SOURCE="--no-index --find-links /tmp/wheelhouse"; else PIP_SOURCE=""; fi \
 && pip install --no-cache-dir $PIP_SOURCE --require-hashes --only-binary=:all: -r /tmp/requirements.lock \
 && pip install --no-cache-dir --no-deps /tmp/*.whl \
 && rm -rf /tmp/*.whl /tmp/requirements.lock /tmp/wheelhouse \
 && chmod -R g=u /opt/app-root

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    MCP_HTTP_HOST=0.0.0.0 \
    MCP_HTTP_PORT=8080 \
    READ_ONLY=true

EXPOSE 8080
ENTRYPOINT ["itom-mcp", "--transport", "http"]
