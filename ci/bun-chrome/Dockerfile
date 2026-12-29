# CI step image for pyramid's perf harness: the bun-git image plus Playwright's
# headless Chromium (`chromium-headless-shell`) and its system libraries.
# PERF_CHROME_PATH points at the binary, so the harness launches it directly
# instead of asking Playwright where it lives.
#
# Built locally on the Mini, never pushed to a registry, like bun-git. Build
# bun-git first: this image starts from its local tag. Rebuild after a
# `docker system prune -a`, or when bun-git or the Playwright pin moves:
#
#   docker build -t greg-zone/bun-chrome:1.5.0-wt0.3.0 ci/bun-chrome
#
# The tag repeats the bun-git tag it starts from. Run Chromium as root in CI
# with `--no-sandbox --disable-dev-shm-usage`: containers have no user
# namespaces for its sandbox and a 64 MB /dev/shm.
ARG BUN_GIT_TAG=1.5.0-wt0.3.0

FROM greg-zone/bun-git:${BUN_GIT_TAG}

ARG PLAYWRIGHT_VERSION=1.66.1

# A fixed browser folder, so the path below does not depend on $HOME.
ENV PLAYWRIGHT_BROWSERS_PATH=/opt/ms-playwright

RUN bunx "playwright@${PLAYWRIGHT_VERSION}" install --with-deps chromium-headless-shell \
    && rm -rf /var/lib/apt/lists/* /root/.bun/install/cache \
    && chrome="$(ls -d /opt/ms-playwright/chromium_headless_shell-*/chrome-*/chrome-headless-shell)" \
    && test -x "$chrome" \
    && ln -s "$chrome" /usr/local/bin/chrome-headless-shell

# A stable path through the symlink, so a Playwright bump that changes the
# browser revision folder does not change what CI reads.
ENV PERF_CHROME_PATH=/usr/local/bin/chrome-headless-shell
