# cortextrace/engine: run as a sidecar sharing the process namespace (shareProcessNamespace: true / --pid=container:<app>).
# No image is published. Build it from the repository root and push it to your own registry:
#   docker build -f deploy/docker/Dockerfile -t registry.example.com/cortextrace/engine:2.0.0 .
FROM node:24-slim
RUN useradd --system --uid 10001 cortextrace && install -d -o 10001 /var/lib/cortextrace
WORKDIR /opt/cortextrace
COPY package.json package-lock.json ./
# all dependencies: the ones the engine needs (zod, yaml, @peculiar/x509) are listed with the dev dependencies
RUN npm ci --ignore-scripts --no-audit --no-fund
COPY src ./src
# numeric, so Kubernetes can check runAsNonRoot
USER 10001
ENV CORTEXTRACE_HOME=/var/lib/cortextrace
VOLUME ["/var/lib/cortextrace"]
ENTRYPOINT ["node", "src/cli.ts", "engine", "--data-dir", "/var/lib/cortextrace"]
