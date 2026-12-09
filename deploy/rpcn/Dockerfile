# syntax=docker/dockerfile:1
# Patched RPCN (RipleyTom/rpcn, AGPL-3.0) for the OveredLink full stack.
# Build context is the OveredLink repository root so the patch set in rpcn-patches/
# is the single source of truth for what runs. See rpcn-patches/README.md.
FROM rust:1-bookworm AS build
ARG RPCN_REPO=https://github.com/RipleyTom/rpcn
ARG RPCN_COMMIT=7a3c3c480d54d7b51a7a231655c778821097ee4e
RUN apt-get update -qq \
    && apt-get install -y -qq --no-install-recommends protobuf-compiler \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
RUN git clone "$RPCN_REPO" rpcn \
    && git -C rpcn checkout -q "$RPCN_COMMIT" \
    && [ "$(git -C rpcn rev-parse HEAD)" = "$RPCN_COMMIT" ]
COPY rpcn-patches/ /patches/
RUN set -e; cd rpcn; for p in /patches/0*.patch; do echo "applying $(basename "$p")"; git apply "$p"; done
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/rpcn/target \
    cd rpcn && cargo build --release --locked && cp target/release/rpcn /rpcn-bin
# Upstream's default scoreboards/redirect tables are kept beside the binary as templates.
RUN mkdir /defaults && cp rpcn/scoreboards.cfg rpcn/server_redirs.cfg /defaults/

FROM debian:bookworm-slim
RUN apt-get update -qq \
    && apt-get install -y -qq --no-install-recommends openssl ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd -g 10001 overedlink && useradd -u 10001 -g 10001 -M -s /usr/sbin/nologin overedlink \
    && mkdir -p /rpcn/db /rpcn-pub && chown -R 10001:10001 /rpcn /rpcn-pub && chmod 2770 /rpcn/db
COPY --from=build /rpcn-bin /usr/local/bin/rpcn
COPY --from=build /defaults /usr/local/share/rpcn-defaults
COPY --chmod=755 deploy/rpcn/entrypoint.sh /usr/local/bin/rpcn-entrypoint
COPY rpcn-patches/ /usr/local/share/rpcn-patches/
USER 10001:10001
WORKDIR /rpcn
EXPOSE 31313/tcp 3657/udp
ENTRYPOINT ["/usr/local/bin/rpcn-entrypoint"]
CMD ["serve"]
