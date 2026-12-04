# cortextrace/engine: run as a sidecar sharing the process namespace (shareProcessNamespace: true / --pid=container:<app>).
FROM node:24-slim
RUN useradd --system --uid 10001 cortextrace
WORKDIR /opt/cortextrace
COPY package.json package-lock.json ./
RUN npm ci --omit=dev
COPY src ./src
USER cortextrace
ENV CORTEXTRACE_HOME=/var/lib/cortextrace
VOLUME ["/var/lib/cortextrace"]
ENTRYPOINT ["node", "src/cli.ts", "engine", "--data-dir", "/var/lib/cortextrace"]
