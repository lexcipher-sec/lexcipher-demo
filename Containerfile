# Demo image: AlmaLinux 10 (OpenSSL 3.5), Python 3, Node.js, and lexcipher-openssl built from
# source with a throwaway DEMO signing key. Never use this key or image in production.
FROM docker.io/library/almalinux:10@sha256:ccf217024b3d5e268cc208d1edb384a1edee6359370cf6ea1ecbc42254e57375 AS build
RUN dnf -y -q install gcc openssl openssl-devel pkgconf-pkg-config git binutils \
 && curl -sSf https://sh.rustup.rs | sh -s -- -y -q --profile minimal
ENV PATH=/root/.cargo/bin:$PATH
# Branch, tag or commit of lexcipher-openssl to build.
ARG LEXCIPHER_REF=v0.4.0
RUN git clone -q https://github.com/lexcipher-sec/lexcipher-openssl /src \
 && git -C /src checkout -q "$LEXCIPHER_REF"
WORKDIR /src
# The provider trusts only keys compiled into it: make a demo key and compile its public half in.
RUN openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out /demo-signing.pem \
 && cargo build --release -q -p lexcipherctl \
 && target/release/lexcipherctl anchor /demo-signing.pem > /anchor.hex \
 && LEXCIPHER_TRUST_ANCHORS=/anchor.hex cargo build --release -q -p lexcipher-provider

FROM docker.io/library/almalinux:10@sha256:ccf217024b3d5e268cc208d1edb384a1edee6359370cf6ea1ecbc42254e57375
RUN dnf -y -q install epel-release \
 && dnf -y -q install python3 python3-pyOpenSSL nodejs openssl nmap procps-ng \
 && dnf clean all
COPY --from=build /src/target/release/lexcipherctl /usr/bin/lexcipherctl
COPY --from=build /src/target/release/liblexcipher_provider.so /usr/lib64/ossl-modules/lexcipher.so
COPY --from=build /demo-signing.pem /etc/lexcipher/demo-signing.pem
COPY . /demo
RUN /demo/scripts/certs.sh /demo/certs
WORKDIR /demo
