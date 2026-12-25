FROM golang:alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS builder
COPY gate/main.go /main.go
RUN CGO_ENABLED=0 go build -trimpath -o /gate /main.go

FROM scratch AS gate
COPY --from=builder /gate /gate
USER 65532:65532
ENTRYPOINT ["/gate"]

FROM node:24-alpine@sha256:deb5d6677935319519001805859a80efb24b45a7e9e291f574809f3b938eba6f AS dependencies
WORKDIR /app
COPY package*.json ./
RUN npm ci --omit=dev --ignore-scripts --no-audit --no-fund && npm cache clean --force
RUN mkdir -p /runtime/lib /runtime/usr/lib /runtime/usr/local/bin && \
    cp -L /lib/ld-musl-*.so.1 /runtime/lib/ && \
    cp -L /usr/lib/libstdc++.so.6 /usr/lib/libgcc_s.so.1 /runtime/usr/lib/ && \
    cp /usr/local/bin/node /runtime/usr/local/bin/

FROM scratch AS game
COPY --from=dependencies /runtime /
WORKDIR /app
COPY --from=dependencies /app/node_modules node_modules
COPY package.json ./
COPY server.js startup-port.js lan-peers.js LICENSE NOTICE ./
COPY games games
COPY bots bots
COPY public public
COPY lang lang
USER 1000:1000
CMD ["/usr/local/bin/node","server.js"]
