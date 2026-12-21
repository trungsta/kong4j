FROM eclipse-temurin:21-jdk AS build
WORKDIR /src
COPY . .
RUN sh build.sh

FROM eclipse-temurin:21-jre
WORKDIR /opt/kong4j
COPY --from=build /src/build/kong4j.jar build/kong4j.jar
COPY --from=build /src/lib lib
ENV KONG_PREFIX=/data \
    KONG_PROXY_LISTEN="0.0.0.0:8000, 0.0.0.0:8443 ssl" \
    KONG_ADMIN_LISTEN="0.0.0.0:8001" \
    KONG_ADMIN_GUI_LISTEN="0.0.0.0:8002"
VOLUME /data
EXPOSE 8000 8443 8001 8002
ENTRYPOINT ["java", "-jar", "build/kong4j.jar"]
CMD ["start"]
