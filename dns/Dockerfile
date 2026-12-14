# syntax=docker/dockerfile:1

ARG app_dir="/home/node/app"


# * Base Node.js image
FROM node:24-alpine3.24@sha256:0a86784c21bbebb1d901d01fcfb06659da580c0d7e81a712d93e4fa2fb3a89f0 AS base
ARG app_dir
WORKDIR ${app_dir}


# * Installing production dependencies
FROM base AS dependencies

# Exclude the dns2 sample TLS key before copying any dependency layers into runtime.
RUN --mount=type=bind,source=package.json,target=package.json \
	--mount=type=bind,source=package-lock.json,target=package-lock.json \
	--mount=type=cache,target=/root/.npm \
	npm ci --omit=dev && \
	rm -rf node_modules/dns2/example && \
	node -e "require('dns2')" && \
	test -z "$(find node_modules -name '*.key' -print -quit)"


# * Installing development dependencies and building the application
FROM base AS build

RUN --mount=type=bind,source=package.json,target=package.json \
	--mount=type=bind,source=package-lock.json,target=package-lock.json \
	--mount=type=cache,target=/root/.npm \
	npm ci

COPY . .
RUN npm run build


# * Running the final application
# Keep the APK inventory and only the libraries required at runtime.
FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS runtime
RUN apk --root /runtime --initdb --no-cache --keys-dir /etc/apk/keys \
    --repositories-file /etc/apk/repositories add --no-scripts alpine-release ca-certificates-bundle libstdc++ \
 && mkdir -p /runtime/tmp && chmod 1777 /runtime/tmp

FROM scratch
COPY --from=runtime /runtime/ /
COPY --from=build /usr/local/bin/node /usr/local/bin/node
COPY --from=build /usr/local/share/doc/node/ /usr/local/share/doc/node/
ENTRYPOINT ["/usr/local/bin/node"]

ARG app_dir
WORKDIR ${app_dir}

ENV NODE_ENV=production
USER 1000:1000

COPY package.json .

COPY --from=dependencies ${app_dir}/node_modules ${app_dir}/node_modules
COPY --from=build ${app_dir}/dist ${app_dir}/dist

CMD ["dist/server.js"]
