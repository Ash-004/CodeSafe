# Praetor — multi-stage build.
# Stage 1: prebuild praetor-emit.jar against JDK 17 + Maven.
# Stage 2: runtime — Python 3.12-slim + JRE 17 + CodeQL bundle + praetor.

# ---------- Stage 1: Java emit jar ----------
FROM eclipse-temurin:17-jdk-jammy AS java-build
WORKDIR /build
RUN apt-get update && apt-get install -y --no-install-recommends maven && rm -rf /var/lib/apt/lists/*
COPY tools/openrewrite-recipe/emit/pom.xml ./pom.xml
COPY tools/openrewrite-recipe/emit/src ./src
RUN mvn -B -DskipTests package

# ---------- Stage 2: CodeQL bundle ----------
FROM curlimages/curl:8.10.1 AS codeql-fetch
ARG CODEQL_VERSION=2.18.4
USER root
WORKDIR /opt
RUN curl -fsSL -o /tmp/codeql.zip \
      "https://github.com/github/codeql-cli-binaries/releases/download/v${CODEQL_VERSION}/codeql-linux64.zip" \
  && cd /opt && unzip -q /tmp/codeql.zip && rm /tmp/codeql.zip

# ---------- Stage 3: Runtime ----------
FROM eclipse-temurin:17-jre-jammy AS runtime
ARG TARGETARCH

RUN apt-get update && apt-get install -y --no-install-recommends \
      python3.12 python3.12-venv python3-pip gitleaks git \
  && rm -rf /var/lib/apt/lists/*

# CodeQL CLI
COPY --from=codeql-fetch /opt/codeql /opt/codeql
ENV PATH=/opt/codeql:$PATH

# Praetor + emit jar
WORKDIR /app
COPY pyproject.toml README.md ./
COPY praetor ./praetor
COPY tools/openrewrite-recipe/emit/pom.xml /app/tools/openrewrite-recipe/emit/pom.xml
COPY --from=java-build /build/target/praetor-emit-0.1.0.jar /app/tools/openrewrite-recipe/emit/target/praetor-emit-0.1.0.jar
ENV PRAETOR_EMIT_JAR=/app/tools/openrewrite-recipe/emit/target/praetor-emit-0.1.0.jar

# Pre-fetch CodeQL Java pack
RUN /opt/codeql/codeql pack download codeql/java-queries codeql/java-all

RUN pip install --no-cache-dir -e '.[llm,server]'

ENTRYPOINT ["python", "-m", "praetor.cli"]
CMD ["--help"]
