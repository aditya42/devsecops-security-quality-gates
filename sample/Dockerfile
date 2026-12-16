FROM eclipse-temurin:21-jre-jammy
WORKDIR /service
COPY target/sample.jar .
COPY target/dependency/ lib/
USER 10001:10001
ENTRYPOINT ["java","-cp","sample.jar:lib/*","lab.Sample"]
