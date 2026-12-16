# The official nginx image (Alpine) with the open-appsec attachment and Brotli.
#
# open-appsec's own image (ghcr.io/openappsec/nginx-attachment) lags behind the nginx releases. A module
# works only with the nginx version it was built for, so both modules are built here, for the newest
# release of the branch you choose. To change to another branch, set NGINX_BRANCH in .env; see the
# README, "The nginx image". The build stops if the source is not signed by an nginx developer, or if
# nginx does not load the modules.

# a branch such as 1.30, or one release in full, such as 1.30.9
ARG NGINX_BRANCH=1.30

# The build and the result start from the same image, so the modules always fit the version
FROM docker.io/library/nginx:${NGINX_BRANCH}-alpine AS base

FROM base AS build
ARG NGINX_BRANCH
# openappsec/attachment has no releases; main as of 2026-08-20
ARG ATTACHMENT_REF=4c88f6389e301fd1958b0448f0e0ce01888a20c5
# google/ngx_brotli has no releases; master as of 2026-10-22
ARG NGX_BROTLI_REF=53e0fb55f250f48fe80c0ddbf6c0f7103cdbaae1

RUN set -eux; \
    version="$(nginx -v 2>&1 | sed 's#.*/##')"; \
    case "$version" in "${NGINX_BRANCH}"|"${NGINX_BRANCH}."*) ;; \
        *) echo "unexpected nginx version: $version" >&2; exit 1 ;; esac; \
    mkdir -p /src; echo "$version" > /src/nginx.version; \
    apk add --no-cache bash git cmake make gcc g++ musl-dev linux-headers pkgconf \
        pcre2-dev openssl-dev zlib-dev brotli-dev dos2unix wget gnupg \
        libxslt-dev gd-dev geoip-dev perl-dev

# The nginx source, signed by one of the developers on https://nginx.org/en/pgp_keys.html.
# The fingerprints are fixed here: Roman Arutyunyan, Sergey Kandaurov, Konstantin Pavlov,
# Sai Krishna Kumar Reddy Yadamakanti.
RUN set -eux; \
    cd /src; version="$(cat nginx.version)"; \
    wget -q "https://nginx.org/download/nginx-$version.tar.gz" \
        "https://nginx.org/download/nginx-$version.tar.gz.asc"; \
    for key in arut pluknet thresh sai; do \
        wget -qO- "https://nginx.org/keys/${key}.key" | gpg --dearmor >> nginx-keys.gpg; \
    done; \
    gpgv --status-fd 1 --keyring /src/nginx-keys.gpg \
        "nginx-$version.tar.gz.asc" "nginx-$version.tar.gz" > /tmp/signature; \
    grep -E '^\[GNUPG:\] VALIDSIG .* (43387825DDB1BB97EC36BA5D007C8D7C15D87369|D6786CE303D9A9022998DC6CC8464D549AF75C0A|13C82A63B603576156E30A4EA0EA981B66B0D967|AC50DD4E7CD5D51FD00D1F4C4DB15B66AA75322B)$' /tmp/signature; \
    tar -xzf "nginx-$version.tar.gz"; \
    mv "nginx-$version" nginx

# The sources of the modules. Both are fixed to one commit, so git checks their content.
# open-appsec's script downloads nginx once more, without a look at certificate or signature: it gets
# the source from above instead.
RUN set -eux; \
    fetch() { git init -q "$1"; git -C "$1" fetch -q --depth 1 "$2" "$3"; git -C "$1" checkout -q FETCH_HEAD; }; \
    fetch /src/attachment https://github.com/openappsec/attachment "${ATTACHMENT_REF}"; \
    fetch /src/ngx_brotli https://github.com/google/ngx_brotli "${NGX_BROTLI_REF}"; \
    git -C /src/ngx_brotli submodule update -q --init --depth 1; \
    script=/src/attachment/attachments/nginx/ngx_module/nginx_version_configuration.sh; \
    sed -i 's#^wget .*#cp "/src/nginx-${NGINX_VERSION}.tar.gz" .#' "$script"; \
    grep -q '^cp "/src/nginx-' "$script"

# HTTP/3: nginx gives modules no Host header there, so open-appsec would not know the host name. See
# docs/agent-behavior.md, "HTTP/3". The build stops if the patch no longer fits.
COPY http3-host.patch /src/
RUN git -C /src/attachment apply /src/http3-host.patch

# From here on nothing comes from the network, whatever the scripts try.
# open-appsec attachment: the module and its libraries
RUN --network=none set -eux; \
    cd /src/attachment; \
    nginx -V > /tmp/nginx.ver 2>&1; \
    ./attachments/nginx/ngx_module/nginx_version_configuration.sh --conf /tmp/nginx.ver /build_out; \
    cmake -DCMAKE_POLICY_VERSION_MINIMUM=3.5 -DCMAKE_INSTALL_PREFIX=/build_out .; \
    make -j"$(nproc)" install; \
    mkdir -p /out/lib /out/modules; \
    cp /build_out/lib/libosrc_compression_utils.so /build_out/lib/libosrc_nginx_attachment_util.so \
       /build_out/lib/libosrc_shmem_ipc.so /build_out/lib/libshmem_ipc_2.so /out/lib/; \
    cp /build_out/lib/libngx_module.so /out/modules/ngx_cp_attachment_module.so

# Brotli as dynamic modules
RUN --network=none set -eux; \
    cd /src/nginx; \
    ./configure --with-compat --add-dynamic-module=/src/ngx_brotli; \
    make -j"$(nproc)" modules; \
    cp objs/ngx_http_brotli_filter_module.so objs/ngx_http_brotli_static_module.so /out/modules/

FROM base
RUN apk add --no-cache libstdc++ brotli-libs
COPY --from=build /out/lib/ /usr/lib/
COPY --from=build /out/modules/ /usr/lib/nginx/modules/
# nginx must load all three modules, or there is no image
RUN set -eux; \
    { for module in ngx_cp_attachment_module ngx_http_brotli_filter_module ngx_http_brotli_static_module; do \
          echo "load_module /usr/lib/nginx/modules/${module}.so;"; done; \
      echo 'pid /tmp/test.pid; events {} http { brotli on; }'; } > /tmp/test.conf; \
    nginx -t -c /tmp/test.conf; \
    rm -f /tmp/test.conf /tmp/test.pid
