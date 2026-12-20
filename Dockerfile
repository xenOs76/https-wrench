FROM scratch

ARG TARGETPLATFORM
COPY ${TARGETPLATFORM}/https-wrench /

ENTRYPOINT ["./https-wrench"]
