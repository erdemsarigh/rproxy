FROM node:22-alpine
WORKDIR /app
ENV NODE_ENV=production RPROXY_HOME=/data
COPY package.json package-lock.json ./
RUN npm ci --omit=dev && ln -s /app/bin/rproxy.js /usr/local/bin/rproxy
COPY bin bin
COPY src src
COPY public public
VOLUME /data
ENTRYPOINT ["rproxy"]
CMD ["serve"]
