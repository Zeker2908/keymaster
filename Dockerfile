
# syntax=docker/dockerfile:1

# ---------- Сборка Native Image ----------
FROM quay.io/quarkus/ubi10-quarkus-mandrel-builder-image:jdk-25 AS build

COPY --chown=quarkus:quarkus --chmod=0755 mvnw /code/mvnw
COPY --chown=quarkus:quarkus .mvn /code/.mvn
COPY --chown=quarkus:quarkus pom.xml /code/

USER quarkus
WORKDIR /code

RUN --mount=type=cache,id=keymaster-maven,target=/home/quarkus/.m2,uid=1001,gid=0 \
    ./mvnw -B dependency:go-offline

COPY --chown=quarkus:quarkus src /code/src

RUN --mount=type=cache,id=keymaster-maven,target=/home/quarkus/.m2,uid=1001,gid=0 \
    ./mvnw package \
        -B \
        -Pnative \
        -Dquarkus.native.container-build=false \
        -DskipTests

# ---------- Runtime ----------
FROM quay.io/quarkus/ubi10-quarkus-micro-image:2.0

WORKDIR /work

COPY --from=build \
    --chown=1001:root \
    --chmod=0755 \
    /code/target/*-runner /work/application

RUN chown 1001:root /work \
    && chmod 775 /work

USER 1001

EXPOSE 8080

ENTRYPOINT ["/work/application"]
