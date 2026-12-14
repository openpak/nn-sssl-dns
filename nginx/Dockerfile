# syntax=docker/dockerfile:1

ARG openssl_version="1.1.1w"
ARG nginx_version="1.24.0"
ARG nginx_dir="/opt/nginx"


FROM ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391 AS build

# * Install build dependencies
RUN apt-get update \
	&& apt-get install -y \
	curl \
	build-essential \
	pkg-config \
	zlib1g-dev \
	&& apt-get clean

# * Download old OpenSSL
ARG openssl_version
RUN curl -fSL https://www.openssl.org/source/openssl-${openssl_version}.tar.gz | tar xz -C /tmp/

# * Download and compile old nginx with custom OpenSSL
ARG nginx_version nginx_dir
RUN curl -fSL http://nginx.org/download/nginx-${nginx_version}.tar.gz | tar xz -C /tmp/
WORKDIR /tmp/nginx-${nginx_version}
RUN ./configure \
	--prefix=${nginx_dir} \
	--with-http_ssl_module \
	--with-openssl=/tmp/openssl-${openssl_version} \
	--with-openssl-opt="enable-weak-ssl-ciphers" \
	--without-http_rewrite_module
RUN make -j$(nproc)
RUN make install


# The nginx master binds 80 and 443 and opens mounted keys. Change the listener, key and log permissions together before dropping master privileges.
FROM ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391 AS final

# * Create required directories
RUN mkdir -p /var/log/nginx

# * Move the nginx and OpenSSL to the container
ARG nginx_dir
COPY --from=build ${nginx_dir} ${nginx_dir}

# * Set PATH to include custom nginx
ENV PATH="${nginx_dir}/sbin:${PATH}"

# * Copy the default nginx configuration
COPY nginx.default.conf /opt/nginx/conf/nginx.conf

# * nginx ports
EXPOSE 80 443

# * Start nginx
CMD ["nginx", "-g", "daemon off;"]
