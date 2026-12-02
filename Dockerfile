FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

# Install prerequisites for OpenSSL + OQS + App dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    dnsutils \
    openssl \
    openssl \
    gcc \
    libffi-dev \
    cmake \
    libtool \
    libssl-dev \
    make \
    git \
    pkg-config \
    ca-certificates \
    && pip install --no-cache-dir cryptography \
    && cd /tmp \
    && git clone -b main https://github.com/open-quantum-safe/liboqs.git \
    && cd liboqs \
    && mkdir build && cd build \
    && cmake -DOQS_USE_OPENSSL=OFF -DBUILD_SHARED_LIBS=ON -DCMAKE_INSTALL_PREFIX=/usr/local .. \
    && make -j4 \
    && make install \
    && cd /tmp \
    && git clone -b main https://github.com/open-quantum-safe/oqs-provider.git \
    && cd oqs-provider \
    && liboqs_DIR=/usr/local cmake -DOPENSSL_ROOT_DIR=/usr -DCMAKE_BUILD_TYPE=Release -DCMAKE_PREFIX_PATH=/usr/local -S . -B _build \
    && cmake --build _build \
    && cmake --install _build \
    && rm -rf /tmp/liboqs /tmp/oqs-provider \
    && apt-get remove -y cmake gcc libtool make git pkg-config libffi-dev \
    && apt-get autoremove -y \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -M -u 10001 appuser

# Configure OpenSSL to load OQS Provider
RUN sed -i 's/\# \[provider_sect\]/\[provider_sect\]\noqsprovider = oqsprovider_sect/g' /etc/ssl/openssl.cnf \
    && sed -i 's/\# \[default_sect\]/\[default_sect\]\nactivate = 1/g' /etc/ssl/openssl.cnf \
    && echo "[oqsprovider_sect]\nactivate = 1" >> /etc/ssl/openssl.cnf \
    && ldconfig

WORKDIR /app
COPY --chown=appuser:appuser app /app/app
RUN mkdir -p /data && chown -R appuser:appuser /data

USER appuser
EXPOSE 8080
CMD ["python", "-m", "app.server"]
