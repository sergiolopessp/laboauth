# ==============================================================================
# Stage 1: Build da aplicação Java 25 com Maven
# ==============================================================================
FROM maven:3.9-eclipse-temurin-25-alpine AS builder
WORKDIR /build

COPY pom.xml .
RUN mvn -B -q dependency:go-offline

COPY src ./src
RUN mvn -B -q clean package -DskipTests

# ==============================================================================
# Stage 2: Runtime mínimo e endurecido em Java 25 (non-root + read-only friendly)
# ==============================================================================
FROM eclipse-temurin:25-jre-alpine AS runtime

RUN addgroup -g 10001 -S appuser \
    && adduser -u 10001 -S -G appuser -H -s /sbin/nologin appuser

WORKDIR /app
COPY --from=builder --chown=10001:10001 /build/target/oauth21-lab.jar /app/oauth21-lab.jar

USER 10001:10001
EXPOSE 9000 8081

ENTRYPOINT ["java", \
  "-XX:+UseContainerSupport", \
  "-XX:+UseCompactObjectHeaders", \
  "-XX:MaxRAMPercentage=75.0", \
  "-XX:+ExitOnOutOfMemoryError", \
  "-Djava.io.tmpdir=/tmp", \
  "-jar", "/app/oauth21-lab.jar"]
