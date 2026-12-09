FROM ubuntu:26.04
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        python3 shellcheck passwd util-linux coreutils findutils grep sed gawk tar \
        openssh-client openssh-server \
    && rm -rf /var/lib/apt/lists/*
