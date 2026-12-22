# syntax=docker/dockerfile:1
# One Dockerfile, three images:
#   docker build --target gateway  -t zero-trust-gateway/gateway .
#   docker build --target admin    -t zero-trust-gateway/admin .
#   docker build --target test-app -t zero-trust-gateway/test-app .
# docker compose (docker-compose.yml) builds them for you.

# ---- Admin UI (React + Vite) ---------------------------------------------------------------
FROM node:22-alpine AS ui
WORKDIR /src/admin-ui
COPY admin-ui/package.json admin-ui/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY admin-ui/ ./
RUN npm test && npm run build

# ---- Java build ------------------------------------------------------------------------------
FROM eclipse-temurin:21-jdk AS build
WORKDIR /src
# Wrapper and build scripts first, so dependency downloads are cached between source changes.
COPY gradlew settings.gradle build.gradle ./
COPY gradle gradle
COPY waf-core/build.gradle waf-core/
COPY gateway/build.gradle gateway/
COPY admin/build.gradle admin/
COPY test-app/build.gradle test-app/
RUN chmod +x gradlew && ./gradlew --no-daemon -q -PskipUi help
COPY . .
COPY --from=ui /src/admin-ui/dist admin-ui/dist
# Tests run in CI (they need Redis and Postgres); the image build only compiles and packages.
RUN ./gradlew --no-daemon -PuiPrebuilt :gateway:bootJar :admin:bootJar :test-app:bootJar \
    && mkdir /out \
    && cp gateway/build/libs/gateway-*-SNAPSHOT.jar /out/gateway.jar \
    && cp admin/build/libs/admin-*-SNAPSHOT.jar /out/admin.jar \
    && cp test-app/build/libs/test-app-*-SNAPSHOT.jar /out/test-app.jar \
    && rm -f /out/*-plain.jar

# ---- Runtime base ---------------------------------------------------------------------------
FROM eclipse-temurin:21-jre-alpine AS runtime
RUN addgroup -S waf && adduser -S -G waf -h /app waf \
    && apk add --no-cache wget
WORKDIR /app
ENV JAVA_TOOL_OPTIONS="-XX:MaxRAMPercentage=75 -XX:+ExitOnOutOfMemoryError"
USER waf

FROM runtime AS gateway
COPY --from=build --chown=waf:waf /out/gateway.jar /app/gateway.jar
RUN mkdir -p /app/data/feeds
VOLUME /app/data
EXPOSE 28490
HEALTHCHECK --interval=15s --timeout=3s --start-period=40s --retries=3 \
    CMD wget -q -O /dev/null http://127.0.0.1:28590/actuator/health || exit 1
ENTRYPOINT ["java", "-jar", "/app/gateway.jar"]

FROM runtime AS admin
COPY --from=build --chown=waf:waf /out/admin.jar /app/admin.jar
RUN mkdir -p /app/data
VOLUME /app/data
EXPOSE 28491
HEALTHCHECK --interval=15s --timeout=3s --start-period=40s --retries=3 \
    CMD wget -q -O /dev/null http://127.0.0.1:28591/actuator/health || exit 1
ENTRYPOINT ["java", "-jar", "/app/admin.jar"]

FROM runtime AS test-app
COPY --from=build --chown=waf:waf /out/test-app.jar /app/test-app.jar
EXPOSE 28480
ENTRYPOINT ["java", "-jar", "/app/test-app.jar"]
