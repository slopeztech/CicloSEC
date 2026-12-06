FROM bridgecrew/checkov@sha256:3f1d4443b31f76a125764803a786f1370a0fe84627d531e8890b7b5d35f73511

USER root
COPY requirements.txt /tmp/ciclosec-checkov-requirements.txt
RUN apt-get update \
    && apt-get install -y --no-install-recommends --only-upgrade \
       openssl=3.5.10-1~deb13u1 libssl3t64=3.5.10-1~deb13u1 \
       openssl-provider-legacy=3.5.10-1~deb13u1 \
    && apt-get purge -y openssh-client \
    && apt-get clean \
    && python -m pip install --no-cache-dir --require-hashes \
       -r /tmp/ciclosec-checkov-requirements.txt \
    && python -m pip uninstall -y wheel \
    && python -m pip check \
    && rm -f /usr/bin/kustomize /usr/local/bin/helm /tmp/ciclosec-checkov-requirements.txt

LABEL tech.slopez.ciclosec.checkov-profile="offline-3.4.14-v1"
