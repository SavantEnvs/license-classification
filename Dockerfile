# syntax=docker/dockerfile:1
# The image ghcr.io/savantenvs/license-classification: the command-line tool with ScanCode Toolkit, licensee, the
# reference ruleset at /usr/share/license-classification/rulesets/reference.json, and the data of its sources, so
# that scan and determine run without network access.

ARG PYTHON_IMAGE=python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
ARG UV_IMAGE=ghcr.io/astral-sh/uv:0.9.7@sha256:ba4857bf2a068e9bc0e64eed8563b065908a4cd6bfb66b531a9c424c8e25e142

FROM ${UV_IMAGE} AS uv

FROM ${PYTHON_IMAGE} AS python-build
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends libgomp1 \
    && rm -rf /var/lib/apt/lists/*
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON=/usr/local/bin/python3 \
    UV_PYTHON_DOWNLOADS=never \
    UV_PROJECT_ENVIRONMENT=/opt/license-classification
WORKDIR /src
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --extra scan --no-install-project
COPY LICENSE README.md ./
COPY src ./src
RUN uv sync --frozen --no-dev --extra scan --no-editable
ENV PATH=/opt/license-classification/bin:$PATH \
    LICENSE_CLASSIFICATION_CACHE_DIR=/usr/share/license-classification/sources
COPY src/license_classification/rulesets/reference.json /usr/share/license-classification/rulesets/reference.json
# ScanCode builds its license index on first use; building it here keeps every scan from paying for it.
RUN license-classification fetch /usr/share/license-classification/rulesets/reference.json \
    && license-classification validate /usr/share/license-classification/rulesets/reference.json \
    && mkdir /tmp/warm && echo 'SPDX-License-Identifier: MIT' > /tmp/warm/a.c \
    && scancode --license --quiet --json /tmp/warm.json /tmp/warm \
    && rm -rf /tmp/warm /tmp/warm.json

FROM ${PYTHON_IMAGE} AS ruby-build
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        build-essential ruby ruby-bundler ruby-dev \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /opt/licensee
COPY docker/licensee/Gemfile docker/licensee/Gemfile.lock ./
RUN bundle config set --local frozen true \
    && bundle config set --local path vendor \
    && bundle install --standalone \
    && bundle binstubs licensee --standalone --path bin \
    && rm -rf vendor/ruby/*/cache

FROM ${PYTHON_IMAGE} AS runtime
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends git libgomp1 ruby \
    && rm -rf /var/lib/apt/lists/*
COPY --from=python-build /opt/license-classification /opt/license-classification
COPY --from=python-build /usr/share/license-classification /usr/share/license-classification
COPY --from=ruby-build /opt/licensee /opt/licensee
# HOME points at a directory every uid can write, because the action runs the image as the runner's uid, which
# has no home directory here, and ScanCode creates its cache under HOME.
ENV PATH=/opt/license-classification/bin:/opt/licensee/bin:$PATH \
    LICENSE_CLASSIFICATION_CACHE_DIR=/usr/share/license-classification/sources \
    HOME=/tmp
# The reference ruleset's source data is licensed under terms, such as CC-BY-3.0, that require their notices to
# travel with the data.
COPY src/license_classification/rulesets/reference.NOTICE /usr/share/doc/license-classification/reference.NOTICE
RUN licensee version && license-classification --version \
    && useradd --uid 1000 --user-group --create-home --shell /usr/sbin/nologin scanner
USER 1000:1000
WORKDIR /work
ENTRYPOINT ["license-classification"]
CMD ["--help"]

# The image with the development dependencies and the tests, for running the tests that need ScanCode Toolkit.
FROM runtime AS test
USER root
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_LINK_MODE=copy \
    UV_PYTHON=/usr/local/bin/python3 \
    UV_PYTHON_DOWNLOADS=never \
    UV_PROJECT_ENVIRONMENT=/opt/license-classification
WORKDIR /src
COPY LICENSE pyproject.toml uv.lock README.md ./
COPY src ./src
COPY tests ./tests
# Root runs this, so its caches must not land under HOME, which the test user has to write.
RUN UV_NO_CACHE=1 uv sync --frozen --extra scan --group dev --no-editable
USER 1000:1000
ENTRYPOINT ["python", "-m", "pytest"]
CMD ["-q", "-p", "no:cacheprovider", "-m", "scancode"]

FROM runtime
